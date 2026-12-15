#include <fcitx-config/iniparser.h>
#include <fcitx-utils/event.h>
#include <fcitx-utils/fs.h>
#include <fcitx-utils/unixfd.h>
#include <fcitx-utils/utf8.h>
#include <fcitx/addonfactory.h>
#include <fcitx/addonmanager.h>
#include <fcitx/inputcontext.h>
#include <fcitx/inputpanel.h>
#include <fcitx/instance.h>

#include <fcntl.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace fcitx;

constexpr size_t MaxBytes = 128 * 1024;
constexpr uint64_t Lifetime = 30'000'000; // microseconds

// Only handles and policy metadata cross exec. A separate process group lets
// us cancel a worker and its CLI/GnuPG descendants if the field goes away.
pid_t launch(std::vector<std::string> args, int input, int output) {
    std::vector<char *> argv;
    for (auto &arg : args) {
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);

    posix_spawn_file_actions_t files;
    posix_spawnattr_t attr;
    if (posix_spawn_file_actions_init(&files) != 0) {
        return -1;
    }
    if (posix_spawnattr_init(&attr) != 0) {
        posix_spawn_file_actions_destroy(&files);
        return -1;
    }
    pid_t pid = -1;
    if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP) ||
        posix_spawnattr_setpgroup(&attr, 0) ||
        posix_spawn_file_actions_adddup2(&files, input, STDIN_FILENO) ||
        posix_spawn_file_actions_adddup2(&files, output, STDOUT_FILENO) ||
        posix_spawn_file_actions_addopen(&files, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ||
        posix_spawn(&pid, argv.front(), &files, &attr, argv.data(), environ)) {
        pid = -1;
    }
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&files);
    return pid;
}

bool ready(InputContext *ic) {
    const auto &panel = ic->inputPanel();
    return ic->hasFocus() && !ic->capabilityFlags().test(CapabilityFlag::Disable) &&
           panel.preedit().empty() && panel.clientPreedit().empty() && !panel.candidateList();
}

class Sealtext final : public AddonInstance {
  public:
    explicit Sealtext(Instance *instance) : instance_(instance) {
        reloadConfig();
        // Invalidate the operation on any edit or focus transition, even if
        // focus returns. This avoids retaining a copy of the whole field.
        for (auto type :
             {EventType::InputContextFocusOut, EventType::InputContextReset,
              EventType::InputContextDestroyed, EventType::InputContextCapabilityChanged,
              EventType::InputContextSurroundingTextUpdated}) {
            handlers_.push_back(instance_->watchEvent(
                type, EventWatcherPhase::PreInputMethod, [this](Event &event) {
                    if (context_.get() ==
                        static_cast<InputContextEvent &>(event).inputContext()) {
                        cancel();
                    }
                }));
        }
        handlers_.push_back(instance_->watchEvent(
            EventType::InputContextKeyEvent, EventWatcherPhase::PreInputMethod,
            [this](Event &event) {
                auto &key = static_cast<KeyEvent &>(event);
                if (pid_ > 0 && !key.isRelease() && !key.key().isModifier() &&
                    !key.rawKey().states().test(KeyState::Repeat)) {
                    cancel();
                }
            }));
        handlers_.push_back(instance_->watchEvent(
            EventType::InputContextKeyEvent, EventWatcherPhase::PostInputMethod,
            [this](Event &event) { handleKey(static_cast<KeyEvent &>(event)); }));
    }

    ~Sealtext() override { cancel(); }

    void reloadConfig() override {
        cancel();
        staged_.clear();
        keys_.clear();
        RawConfig config;
        readAsIni(config, "conf/sealtext.conf");
        executable_ = config["SealtextPath"].value();
        signer_ = config["Signer"].value();
        recipients_ = config["Recipients"].value();
        target_ = config["Target"].value();
        useAtspi_ = config["UseAtspi"].value() == "True";
        const bool disclose = config["Disclosure"].value() == "PyQt6";
        if (executable_.empty() || executable_.front() != '/' || signer_.empty() ||
            target_.empty() || target_ == "unspecified") {
            return;
        }
        for (std::string name : {"Seal", "Commit", "Stage", "Insert", "Reveal", "Copy"}) {
            if ((name == "Seal" && recipients_.empty()) ||
                ((name == "Reveal" || name == "Copy") && !disclose)) {
                continue;
            }
            Key key = Key(config[name + "Key"].value()).normalize();
            if (key.isValid() && key.hasModifier() && !key.isModifier()) {
                name.front() = std::tolower(name.front());
                keys_.emplace_back(key, name);
            }
        }
    }

  private:
    void message(InputContext *ic, const char *text) {
        instance_->showCustomInputMethodInformation(ic, text);
    }

    void handleKey(KeyEvent &event) {
        auto *ic = event.inputContext();
        if (keys_.empty() || event.isRelease() || event.accepted() || !ready(ic)) {
            return;
        }
        for (const auto &[key, action] : keys_) {
            if (!event.key().check(key)) {
                continue;
            }
            if (action != "insert" &&
                ic->capabilityFlags().testAny(CapabilityFlag::PasswordOrSensitive)) {
                return;
            }
            event.filterAndAccept();
            if (!event.rawKey().states().test(KeyState::Repeat)) {
                start(ic, action);
            }
            return;
        }
    }

    void start(InputContext *ic, const std::string &action) {
        const auto &text = ic->surroundingText();
        std::string input, program;
        if (action == "insert") {
            if (staged_.empty() || now(CLOCK_MONOTONIC) >= expires_) {
                message(ic, "Sealtext: stage ciphertext first");
                return;
            }
            input = std::exchange(staged_, {});
        } else {
            if (action == "stage") {
                staged_.clear();
            }
            if (ic->capabilityFlags().test(CapabilityFlag::SurroundingText) &&
                text.isValid() && text.cursor() != text.anchor()) {
                input = text.selectedText();
            } else if (useAtspi_ && !ic->program().empty()) {
                program = ic->program();
            } else {
                message(ic, "Sealtext: no selection available");
                return;
            }
        }
        UnixFD source = UnixFD::own(memfd_create("sealtext-input", MFD_CLOEXEC));
        UnixFD result = UnixFD::own(memfd_create("sealtext-output", MFD_CLOEXEC));
        if (input.size() > MaxBytes || !source.isValid() || !result.isValid() ||
            fs::safeWrite(source.fd(), input.data(), input.size()) != ssize_t(input.size()) ||
            lseek(source.fd(), 0, SEEK_SET) < 0 ||
            (pid_ = launch({HELPER_DIR "/worker.py", action, executable_, signer_, target_,
                            action == "seal" ? recipients_ : "", program},
                           source.fd(), result.fd())) < 0) {
            message(ic, "Sealtext: cannot start operation");
            return;
        }
        context_ = ic->watch();
        action_ = action;
        output_ = std::move(result);
        deadline_ = now(CLOCK_MONOTONIC) + Lifetime;
        timer_ = instance_->eventLoop().addTimeEvent(
            CLOCK_MONOTONIC, now(CLOCK_MONOTONIC) + 20'000, 1'000,
            [this](EventSourceTime *timer, uint64_t) {
                pollWorker(timer);
                return true;
            });
    }

    void cancel() {
        // Fcitx reaps abandoned children. Never signal an already reaped PID.
        if (pid_ > 0 && waitpid(pid_, nullptr, WNOHANG) == 0) {
            kill(-pid_, SIGKILL);
        }
        pid_ = -1;
        if (timer_) {
            timer_->setEnabled(false);
        }
        context_.unwatch();
        output_.reset();
    }

    void pollWorker(EventSourceTime *timer) {
        auto *ic = context_.get();
        if (!ic || !ready(ic) || now(CLOCK_MONOTONIC) >= deadline_) {
            cancel();
            return;
        }
        int status = 0;
        auto ret = waitpid(pid_, &status, WNOHANG);
        if (ret == 0 || (ret < 0 && errno == EINTR)) {
            timer->setNextInterval(20'000);
            timer->setOneShot();
            return;
        }
        pid_ = -1;
        auto output = std::move(output_);
        cancel();
        if (ret > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 2) {
            message(ic, "Sealtext: CLI warning. Check recipients with sealtext inspect");
        } else if (ret < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
                   !deliver(ic, output.fd())) {
            message(ic, "Sealtext: check selection, keys, recipients and target");
        }
    }

    bool deliver(InputContext *ic, int fd) {
        auto size = lseek(fd, 0, SEEK_END);
        if (size <= 0 || size > off_t(MaxBytes) || lseek(fd, 0, SEEK_SET) < 0) {
            return false;
        }
        if (action_ == "reveal" || action_ == "copy") {
            UnixFD sink = UnixFD::own(open("/dev/null", O_WRONLY | O_CLOEXEC));
            return sink.isValid() &&
                   launch({HELPER_DIR "/disclose.py", action_}, fd, sink.fd()) > 0;
        }
        std::string result(size, '\0');
        if (fs::safeRead(fd, result.data(), size) != size ||
            result.find('\0') != std::string::npos || !utf8::validate(result)) {
            return false;
        }
        if (action_ == "stage") {
            staged_ = std::move(result);
            expires_ = now(CLOCK_MONOTONIC) + Lifetime;
            expiry_ = instance_->eventLoop().addTimeEvent(
                CLOCK_MONOTONIC, expires_, 0, [this](EventSourceTime *, uint64_t) {
                    staged_.clear();
                    return false;
                });
            message(ic, "Sealtext: insert within 30 seconds");
        } else {
            // Native Wayland input-method requests have a 4000-byte limit.
            if ((ic->frontendName() == "wayland" || ic->frontendName() == "wayland_v2") &&
                result.size() > 4000) {
                return false;
            }
            // Let the editor replace its selection in a single commit.
            ic->commitString(result);
        }
        return true;
    }

    Instance *instance_;
    std::vector<std::unique_ptr<HandlerTableEntry<EventHandler>>> handlers_;
    std::vector<std::pair<Key, std::string>> keys_;
    std::string executable_, signer_, recipients_, target_;
    bool useAtspi_ = false;
    TrackableObjectReference<InputContext> context_;
    std::string action_, staged_;
    pid_t pid_ = -1;
    UnixFD output_;
    uint64_t deadline_ = 0, expires_ = 0;
    std::unique_ptr<EventSourceTime> timer_, expiry_;
};

class Factory final : public AddonFactory {
    AddonInstance *create(AddonManager *manager) override {
        return new Sealtext(manager->instance());
    }
};
} // namespace

FCITX_ADDON_FACTORY_V2(sealtext, Factory)
