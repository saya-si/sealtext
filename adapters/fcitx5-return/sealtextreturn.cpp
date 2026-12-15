#include <fcitx-utils/capabilityflags.h>
#include <fcitx-utils/event.h>
#include <fcitx-utils/fs.h>
#include <fcitx-utils/log.h>
#include <fcitx-utils/trackableobject.h>
#include <fcitx/addonfactory.h>
#include <fcitx/addonmanager.h>
#include <fcitx/event.h>
#include <fcitx/inputcontext.h>
#include <fcitx/inputcontextmanager.h>
#include <fcitx/inputpanel.h>
#include <fcitx/instance.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace fcitx;

constexpr std::array<unsigned char, 4> Magic{'S', 'T', 'X', 'R'};
constexpr uint8_t Version = 1;
constexpr uint8_t Begin = 1;
constexpr uint8_t Commit = 2;
constexpr uint8_t Cancel = 3;
constexpr uint8_t BeginReply = 0x81;
constexpr uint8_t CommitReply = 0x82;
constexpr uint16_t Ok = 0;
constexpr uint16_t NoContext = 1;
constexpr uint16_t Busy = 2;
constexpr uint16_t Stale = 3;
constexpr uint16_t Invalid = 4;
constexpr uint16_t Expired = 5;
constexpr size_t HeaderSize = 8;
constexpr size_t AnchorSize = 20;
constexpr size_t MaxCiphertext = 128 * 1024;
constexpr size_t MaxSurrounding = 256 * 1024;
constexpr uint64_t TransactionLifetime = 120'000'000; // microseconds
constexpr uint64_t ReturnFocusGrace = 1'500'000;      // microseconds
constexpr uint64_t DepartureResetGrace = 100'000;     // microseconds

uint16_t read16(const unsigned char *data) {
    uint16_t value = 0;
    std::memcpy(&value, data, sizeof(value));
    return ntohs(value);
}

void append16(std::vector<unsigned char> &out, uint16_t value) {
    value = htons(value);
    const auto *bytes = reinterpret_cast<const unsigned char *>(&value);
    out.insert(out.end(), bytes, bytes + sizeof(value));
}

void append32(std::vector<unsigned char> &out, uint32_t value) {
    value = htonl(value);
    const auto *bytes = reinterpret_cast<const unsigned char *>(&value);
    out.insert(out.end(), bytes, bytes + sizeof(value));
}

std::vector<unsigned char> packet(uint8_t operation, uint16_t status,
                                  std::string_view payload = {}) {
    std::vector<unsigned char> result;
    result.reserve(HeaderSize + payload.size());
    result.insert(result.end(), Magic.begin(), Magic.end());
    result.push_back(Version);
    result.push_back(operation);
    append16(result, status);
    result.insert(result.end(), payload.begin(), payload.end());
    return result;
}

bool exactArmor(std::string_view value) {
    constexpr std::string_view Prefix = "-----BEGIN PGP MESSAGE-----\n";
    constexpr std::string_view Suffix = "-----END PGP MESSAGE-----\n";
    if (value.empty() || value.size() > MaxCiphertext ||
        value.find('\0') != std::string_view::npos ||
        !value.starts_with(Prefix) || !value.ends_with(Suffix)) {
        return false;
    }
    const auto firstEnd = value.find("-----END PGP MESSAGE-----");
    const auto secondBegin = value.find("-----BEGIN PGP MESSAGE-----", Prefix.size());
    return firstEnd == value.size() - Suffix.size() &&
           secondBegin == std::string_view::npos;
}

bool eligible(InputContext *ic) {
    if (!ic || !ic->hasFocus() ||
        ic->capabilityFlags().test(CapabilityFlag::Disable)) {
        return false;
    }
    const auto &panel = ic->inputPanel();
    return panel.preedit().empty() && panel.clientPreedit().empty() &&
           !panel.candidateList();
}

std::string runtimeSocketPath() {
    if (const char *overridePath = std::getenv("SEALTEXT_FCITX_RETURN_SOCKET")) {
        return overridePath;
    }
    const char *runtime = std::getenv("XDG_RUNTIME_DIR");
    if (!runtime || !*runtime) {
        return {};
    }
    return std::string(runtime) + "/sealtext/fcitx-return.sock";
}

bool privateDirectory(const std::string &path) {
    if (::mkdir(path.c_str(), 0700) < 0 && errno != EEXIST) {
        return false;
    }
    struct stat status {};
    return ::lstat(path.c_str(), &status) == 0 && S_ISDIR(status.st_mode) &&
           status.st_uid == ::getuid() && (status.st_mode & 0077) == 0;
}

bool activeSocket(const std::string &path) {
    int probe = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (probe < 0) {
        return false;
    }
    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    const bool active = ::connect(probe, reinterpret_cast<sockaddr *>(&address),
                                  sizeof(address)) == 0;
    ::close(probe);
    return active;
}

class SealtextReturn final : public AddonInstance {
public:
    explicit SealtextReturn(Instance *instance) : instance_(instance) {
        installWatchers();
        setupSocket();
    }

    ~SealtextReturn() override {
        clearClient();
        listenerEvent_.reset();
        if (listener_ >= 0) {
            ::close(listener_);
        }
        if (!socketPath_.empty()) {
            ::unlink(socketPath_.c_str());
        }
    }

private:
    enum class State { AwaitBegin, AwaitCommit };

    void installWatchers() {
        auto watch = [this](EventType type, auto callback) {
            handlers_.push_back(instance_->watchEvent(
                type, EventWatcherPhase::PostInputMethod,
                [this, callback](Event &event) {
                    if (client_ >= 0) {
                        callback(static_cast<InputContextEvent &>(event));
                    }
                }));
        };
        watch(EventType::InputContextFocusOut,
              [this](InputContextEvent &event) { focusOut(event.inputContext()); });
        watch(EventType::InputContextFocusIn,
              [this](InputContextEvent &event) { focusIn(event.inputContext()); });
        watch(EventType::InputContextReset,
              [this](InputContextEvent &event) { reset(event.inputContext()); });
        for (auto type : {EventType::InputContextDestroyed,
                          EventType::InputContextCapabilityChanged}) {
            watch(type, [this](InputContextEvent &event) {
                if (context_.get() == event.inputContext()) {
                    invalidate();
                }
            });
        }
        handlers_.push_back(instance_->watchEvent(
            EventType::InputContextKeyEvent, EventWatcherPhase::PreInputMethod,
            [this](Event &event) {
                if (client_ < 0) {
                    return;
                }
                auto &key = static_cast<KeyEvent &>(event);
                if (!key.isRelease() && !key.key().isModifier() &&
                    !key.rawKey().states().test(KeyState::Repeat)) {
                    invalidate();
                }
            }));
    }

    void setupSocket() {
        socketPath_ = runtimeSocketPath();
        if (socketPath_.empty() || socketPath_.size() >= sizeof(sockaddr_un::sun_path)) {
            FCITX_WARN() << "Sealtext Return: invalid runtime socket path";
            return;
        }
        const auto slash = socketPath_.find_last_of('/');
        if (slash == std::string::npos || !privateDirectory(socketPath_.substr(0, slash))) {
            FCITX_WARN() << "Sealtext Return: unsafe runtime directory";
            socketPath_.clear();
            return;
        }
        struct stat existing {};
        if (::lstat(socketPath_.c_str(), &existing) == 0) {
            if (!S_ISSOCK(existing.st_mode) || existing.st_uid != ::getuid() ||
                activeSocket(socketPath_)) {
                FCITX_WARN() << "Sealtext Return: socket path is already active or unsafe";
                socketPath_.clear();
                return;
            }
            if (::unlink(socketPath_.c_str()) < 0) {
                socketPath_.clear();
                return;
            }
        } else if (errno != ENOENT) {
            socketPath_.clear();
            return;
        }

        listener_ = ::socket(AF_UNIX,
                             SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (listener_ < 0) {
            return;
        }
        sockaddr_un address {};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, socketPath_.c_str(), socketPath_.size() + 1);
        if (::bind(listener_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) < 0 ||
            ::chmod(socketPath_.c_str(), 0600) < 0 || ::listen(listener_, 4) < 0) {
            ::close(listener_);
            listener_ = -1;
            ::unlink(socketPath_.c_str());
            socketPath_.clear();
            return;
        }
        listenerEvent_ = instance_->eventLoop().addIOEvent(
            listener_, IOEventFlag::In,
            [this](EventSourceIO *, int, IOEventFlags) {
                acceptClients();
                return true;
            });
        FCITX_INFO() << "Sealtext Return: listening on " << socketPath_;
    }

    static bool sameUser(int fd) {
        ucred credentials {};
        socklen_t size = sizeof(credentials);
        return ::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) == 0 &&
               size == sizeof(credentials) && credentials.uid == ::getuid();
    }

    void acceptClients() {
        while (true) {
            int accepted = ::accept4(listener_, nullptr, nullptr,
                                     SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (accepted < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    FCITX_WARN() << "Sealtext Return: accept failed";
                }
                return;
            }
            if (!sameUser(accepted)) {
                ::close(accepted);
                continue;
            }
            if (client_ >= 0) {
                const auto reply = packet(BeginReply, Busy);
                ::send(accepted, reply.data(), reply.size(), MSG_NOSIGNAL);
                ::close(accepted);
                continue;
            }
            client_ = accepted;
            state_ = State::AwaitBegin;
            clientEvent_ = instance_->eventLoop().addIOEvent(
                client_, IOEventFlags{IOEventFlag::In, IOEventFlag::Hup, IOEventFlag::Err},
                [this](EventSourceIO *, int, IOEventFlags) {
                    readPackets();
                    return true;
                });
        }
    }

    void readPackets() {
        std::array<unsigned char, HeaderSize + MaxCiphertext> buffer {};
        while (client_ >= 0) {
            const auto received = ::recv(client_, buffer.data(), buffer.size(),
                                         MSG_DONTWAIT | MSG_TRUNC);
            if (received == 0) {
                clearClient();
                return;
            }
            if (received < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return;
                }
                if (errno == EINTR) {
                    continue;
                }
                clearClient();
                return;
            }
            if (static_cast<size_t>(received) > buffer.size() ||
                static_cast<size_t>(received) < HeaderSize) {
                respond(state_ == State::AwaitBegin ? BeginReply : CommitReply,
                        Invalid, true);
                return;
            }
            handlePacket(buffer.data(), static_cast<size_t>(received));
        }
    }

    void handlePacket(const unsigned char *data, size_t size) {
        if (!std::equal(Magic.begin(), Magic.end(), data) || data[4] != Version) {
            respond(state_ == State::AwaitBegin ? BeginReply : CommitReply, Invalid,
                    true);
            return;
        }
        const uint8_t operation = data[5];
        const uint16_t suppliedStatus = read16(data + 6);
        const std::string_view payload(
            reinterpret_cast<const char *>(data + HeaderSize), size - HeaderSize);
        if (suppliedStatus != 0) {
            respond(state_ == State::AwaitBegin ? BeginReply : CommitReply, Invalid,
                    true);
            return;
        }
        if (operation == Cancel && payload.empty()) {
            clearClient();
            return;
        }
        if (state_ == State::AwaitBegin) {
            if (operation != Begin || !payload.empty()) {
                respond(BeginReply, Invalid, true);
                return;
            }
            beginTransaction();
            return;
        }
        if (operation != Commit || !exactArmor(payload) ||
            payload.size() > maximumCiphertext_) {
            respond(CommitReply, Invalid, true);
            return;
        }
        pendingCiphertext_.assign(payload);
        if (!tryCommit()) {
            if (invalid_) {
                respond(CommitReply, Stale, true);
            } else {
                focusTimer_ = instance_->eventLoop().addTimeEvent(
                    CLOCK_MONOTONIC, now(CLOCK_MONOTONIC) + ReturnFocusGrace, 0,
                    [this](EventSourceTime *, uint64_t) {
                        if (client_ >= 0 && !pendingCiphertext_.empty()) {
                            respond(CommitReply, Expired, true);
                        }
                        return false;
                    });
            }
        }
    }

    void beginTransaction() {
        auto *ic = instance_->inputContextManager().lastFocusedInputContext();
        if (!ic || !eligible(ic)) {
            respond(BeginReply, NoContext, true);
            return;
        }
        context_ = ic->watch();
        uuid_ = ic->uuid();
        program_ = ic->program();
        frontend_ = std::string(ic->frontendName());
        display_ = ic->display();
        capabilities_ = ic->capabilityFlags();
        invalid_ = false;
        focusOuts_ = 0;
        returned_ = false;
        pendingCiphertext_.clear();

        hasSurrounding_ = false;
        const bool sensitive =
            capabilities_.testAny(CapabilityFlag::PasswordOrSensitive);
        const auto &surrounding = ic->surroundingText();
        if (!sensitive && capabilities_.test(CapabilityFlag::SurroundingText) &&
            surrounding.isValid()) {
            if (surrounding.text().size() > MaxSurrounding) {
                clearContext();
                respond(BeginReply, NoContext, true);
                return;
            }
            hasSurrounding_ = true;
            surroundingText_ = surrounding.text();
            surroundingCursor_ = surrounding.cursor();
            surroundingAnchor_ = surrounding.anchor();
        }

        const auto &rect = ic->cursorRect();
        maximumCiphertext_ = MaxCiphertext;
        std::vector<unsigned char> anchor;
        anchor.reserve(AnchorSize);
        append32(anchor, static_cast<uint32_t>(rect.left()));
        append32(anchor, static_cast<uint32_t>(rect.top()));
        append32(anchor, static_cast<uint32_t>(rect.width()));
        append32(anchor, static_cast<uint32_t>(rect.height()));
        append32(anchor, static_cast<uint32_t>(maximumCiphertext_));
        state_ = State::AwaitCommit;
        lifetimeTimer_ = instance_->eventLoop().addTimeEvent(
            CLOCK_MONOTONIC, now(CLOCK_MONOTONIC) + TransactionLifetime, 0,
            [this](EventSourceTime *, uint64_t) {
                if (client_ >= 0) {
                    respond(CommitReply, Expired, true);
                }
                return false;
            });
        sendPacket(packet(BeginReply, Ok, std::string_view(
                                             reinterpret_cast<const char *>(anchor.data()),
                                             anchor.size())));
    }

    void reset(InputContext *ic) {
        if (context_.get() != ic) {
            return;
        }
        // Qt/Fcitx normally emits one or more Reset events immediately before
        // the first FocusOut. Accept only that tightly bounded departure
        // sequence; a standalone reset while the target remains focused makes
        // the retained context ambiguous and therefore stale.
        if (focusOuts_ == 0 && !returned_ && ic->hasFocus()) {
            departureResetTimer_.reset();
            departureResetTimer_ = instance_->eventLoop().addTimeEvent(
                CLOCK_MONOTONIC, now(CLOCK_MONOTONIC) + DepartureResetGrace, 0,
                [this](EventSourceTime *, uint64_t) {
                    if (client_ >= 0 && context_.get() && focusOuts_ == 0) {
                        invalidate();
                    }
                    return false;
                });
            return;
        }
        invalidate();
    }

    void focusOut(InputContext *ic) {
        if (context_.get() != ic) {
            return;
        }
        departureResetTimer_.reset();
        ++focusOuts_;
        if (focusOuts_ != 1 || returned_) {
            invalidate();
        }
    }

    void focusIn(InputContext *ic) {
        if (!context_.get()) {
            return;
        }
        if (context_.get() != ic) {
            invalidate();
            return;
        }
        if (focusOuts_ != 1) {
            invalidate();
            return;
        }
        returned_ = true;
        if (!pendingCiphertext_.empty()) {
            if (!tryCommit() && invalid_) {
                respond(CommitReply, Stale, true);
            }
        }
    }

    void invalidate() {
        invalid_ = true;
        if (!pendingCiphertext_.empty() && client_ >= 0) {
            respond(CommitReply, Stale, true);
        }
    }

    bool revalidates(InputContext *ic) const {
        if (!ic || invalid_ || !returned_ || focusOuts_ != 1 ||
            !eligible(ic) || ic->uuid() != uuid_ || ic->program() != program_ ||
            std::string(ic->frontendName()) != frontend_ ||
            ic->display() != display_ || ic->capabilityFlags() != capabilities_) {
            return false;
        }
        if (hasSurrounding_) {
            const auto &current = ic->surroundingText();
            if (!current.isValid() || current.text() != surroundingText_ ||
                current.cursor() != surroundingCursor_ ||
                current.anchor() != surroundingAnchor_) {
                return false;
            }
        }
        return true;
    }

    bool tryCommit() {
        auto *ic = context_.get();
        const bool valid = revalidates(ic);
        if (pendingCiphertext_.empty() || !valid) {
            return false;
        }
        auto ciphertext = std::exchange(pendingCiphertext_, {});
        ic->commitString(ciphertext);
        respond(CommitReply, Ok, true);
        return true;
    }

    bool sendPacket(const std::vector<unsigned char> &data) {
        if (client_ < 0) {
            return false;
        }
        const auto sent = ::send(client_, data.data(), data.size(), MSG_NOSIGNAL);
        if (sent != static_cast<ssize_t>(data.size())) {
            clearClient();
            return false;
        }
        return true;
    }

    void respond(uint8_t operation, uint16_t status, bool closeAfter) {
        const auto response = packet(operation, status);
        if (sendPacket(response) && closeAfter) {
            clearClient();
        }
    }

    void clearContext() {
        context_.unwatch();
        program_.clear();
        frontend_.clear();
        display_.clear();
        surroundingText_.clear();
        pendingCiphertext_.clear();
        hasSurrounding_ = false;
        invalid_ = false;
        focusOuts_ = 0;
        returned_ = false;
        maximumCiphertext_ = 0;
        lifetimeTimer_.reset();
        focusTimer_.reset();
        departureResetTimer_.reset();
    }

    void clearClient() {
        clientEvent_.reset();
        if (client_ >= 0) {
            ::close(client_);
            client_ = -1;
        }
        state_ = State::AwaitBegin;
        clearContext();
    }

    Instance *instance_;
    std::vector<std::unique_ptr<HandlerTableEntry<EventHandler>>> handlers_;
    int listener_ = -1;
    int client_ = -1;
    std::string socketPath_;
    std::unique_ptr<EventSourceIO> listenerEvent_;
    std::unique_ptr<EventSourceIO> clientEvent_;
    std::unique_ptr<EventSourceTime> lifetimeTimer_;
    std::unique_ptr<EventSourceTime> focusTimer_;
    std::unique_ptr<EventSourceTime> departureResetTimer_;
    State state_ = State::AwaitBegin;

    TrackableObjectReference<InputContext> context_;
    ICUUID uuid_ {};
    std::string program_;
    std::string frontend_;
    std::string display_;
    CapabilityFlags capabilities_;
    bool hasSurrounding_ = false;
    std::string surroundingText_;
    unsigned int surroundingCursor_ = 0;
    unsigned int surroundingAnchor_ = 0;
    bool invalid_ = false;
    unsigned int focusOuts_ = 0;
    bool returned_ = false;
    size_t maximumCiphertext_ = 0;
    std::string pendingCiphertext_;
};

class Factory final : public AddonFactory {
    AddonInstance *create(AddonManager *manager) override {
        return new SealtextReturn(manager->instance());
    }
};
} // namespace

FCITX_ADDON_FACTORY_V2(sealtextreturn, Factory)
