#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <jni.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <android/log.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <sched.h>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

#include "zygisk.hpp"
#include "rkp_parser.hpp"
#include "prop_patcher.hpp"

namespace {

static constexpr const char* kLogTag = "DuckRkpSpoof";
static constexpr const char* kConfPath = "/data/adb/modules/duck_rkp_spoof/config.conf";
static constexpr const char* kRuntimeLog = "/data/adb/modules/duck_rkp_spoof/runtime.log";

static constexpr uint8_t kCmdQuery = 1;
static constexpr uint8_t kCmdSchedulePostBind = 2;
static constexpr uint8_t kCmdDone = 3;

static constexpr uint8_t kPatchModeMmapOnly = 1;
static constexpr uint8_t kPatchModeBindAndMmap = 2;

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, kLogTag, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, kLogTag, __VA_ARGS__)

bool read_all(int fd, void* dst, size_t n) {
    auto* p = static_cast<uint8_t*>(dst);
    size_t got = 0;
    while (got < n) {
        ssize_t r = ::read(fd, p + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        got += static_cast<size_t>(r);
    }
    return true;
}

bool write_all(int fd, const void* src, size_t n) {
    const auto* p = static_cast<const uint8_t*>(src);
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = ::write(fd, p + sent, n - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        sent += static_cast<size_t>(w);
    }
    return true;
}

bool send_u8(int fd, uint8_t v) { return write_all(fd, &v, sizeof(v)); }
bool recv_u8(int fd, uint8_t& v) { return read_all(fd, &v, sizeof(v)); }
bool send_u32(int fd, uint32_t v) { return write_all(fd, &v, sizeof(v)); }
bool recv_u32(int fd, uint32_t& v) { return read_all(fd, &v, sizeof(v)); }

bool send_str(int fd, const std::string& s) {
    if (s.size() > 4096) return false;
    uint32_t len = static_cast<uint32_t>(s.size());
    if (!send_u32(fd, len)) return false;
    if (len == 0) return true;
    return write_all(fd, s.data(), len);
}

bool recv_str(int fd, std::string& s) {
    uint32_t len = 0;
    if (!recv_u32(fd, len) || len > 4096) return false;
    s.assign(len, '\0');
    if (len == 0) return true;
    return read_all(fd, s.data(), len);
}

std::string trim(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
}

std::string unquote(const std::string& s) {
    std::string t = trim(s);
    if (t.size() >= 2 && ((t.front() == '\'' && t.back() == '\'') || (t.front() == '"' && t.back() == '"'))) {
        return t.substr(1, t.size() - 2);
    }
    return t;
}

void append_runtime_log(const std::string& line) {
    struct stat st {};
    const char* mode = "a";
    if (::stat(kRuntimeLog, &st) == 0 && st.st_size > 65536) {
        mode = "w";
    }
    FILE* fp = std::fopen(kRuntimeLog, mode);
    if (!fp) return;
    std::time_t now = std::time(nullptr);
    struct tm tm_buf {};
    localtime_r(&now, &tm_buf);
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_buf);
    std::fprintf(fp, "[%s] %s\n", ts, line.c_str());
    std::fclose(fp);
    ::chmod(kRuntimeLog, 0644);
}

struct ModuleConfig {
    bool enabled = true;
    std::string mfr_mode = "auto";
    std::string manual_mfr;
    std::string keybox_path = "/data/misc/keystore/omk/keybox.xml";
    uint8_t patch_mode = kPatchModeBindAndMmap;
    std::vector<std::string> targets = {"com.eltavine.duckdetector"};
};

ModuleConfig load_config() {
    ModuleConfig cfg;
    std::ifstream ifs(kConfPath);
    if (!ifs.is_open()) return cfg;
    std::string line;
    while (std::getline(ifs, line)) {
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(t.substr(0, eq));
        std::string val = unquote(t.substr(eq + 1));
        if (key == "ENABLED") {
            cfg.enabled = (val != "0" && val != "false");
        } else if (key == "MFR_MODE") {
            cfg.mfr_mode = (val == "manual") ? "manual" : "auto";
        } else if (key == "MANUAL_MFR") {
            cfg.manual_mfr = val;
        } else if (key == "KEYBOX_PATH") {
            if (!val.empty()) cfg.keybox_path = val;
        } else if (key == "PATCH_MODE") {
            cfg.patch_mode = (val == "mmap_only") ? kPatchModeMmapOnly : kPatchModeBindAndMmap;
        } else if (key == "TARGETS") {
            cfg.targets.clear();
            std::stringstream ss(val);
            std::string item;
            while (std::getline(ss, item, ',')) {
                std::string pkg = trim(item);
                if (!pkg.empty()) cfg.targets.push_back(pkg);
            }
            if (cfg.targets.empty()) cfg.targets.push_back("com.eltavine.duckdetector");
        }
    }
    return cfg;
}

bool matches_target(const std::string& nice_name, const std::vector<std::string>& targets) {
    for (const auto& pkg : targets) {
        if (nice_name == pkg) return true;
        if (nice_name.size() > pkg.size() &&
            nice_name.compare(0, pkg.size(), pkg) == 0 &&
            nice_name[pkg.size()] == ':') {
            return true;
        }
    }
    return false;
}

std::string resolve_target_manufacturer(const ModuleConfig& cfg, std::string& resolved_src) {
    if (cfg.mfr_mode == "manual") {
        resolved_src = "manual";
        return cfg.manual_mfr;
    }

    std::vector<std::string> candidates;
    if (!cfg.keybox_path.empty()) candidates.push_back(cfg.keybox_path);
    candidates.push_back("/data/misc/keystore/omk/keybox.xml");
    candidates.push_back("/data/adb/teesim/keybox.xml");
    candidates.push_back("/data/adb/tricky_store/keybox.xml");

    for (const auto& p : candidates) {
        std::string m = rkp::extract_manufacturer_from_keybox_xml(p);
        if (!m.empty()) {
            resolved_src = p;
            return m;
        }
    }
    return {};
}

uint64_t fnv1a_64(const std::string& s) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

std::string read_ns_link(const std::string& path) {
    char buf[128] = {};
    ssize_t n = ::readlink(path.c_str(), buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    return std::string(buf, static_cast<size_t>(n));
}

bool copy_selinux_xattr(const std::string& src, const std::string& dst) {
    char ctx[256] = {};
    ssize_t len = ::getxattr(src.c_str(), "security.selinux", ctx, sizeof(ctx));
    if (len <= 0) return false;
    return ::setxattr(dst.c_str(), "security.selinux", ctx, static_cast<size_t>(len), 0) == 0;
}

struct PatchEntry {
    uint32_t offset = 0;
    std::string prop_name;
};

struct VmaTarget {
    uintptr_t start = 0;
    size_t size = 0;
    std::string path;
    std::vector<PatchEntry> entries;
};

struct BindPair {
    std::string orig_path;
    std::string dst_path;
    int patched_count = 0;
};

struct ProcStatus {
    bool exists = false;
    uint32_t real_uid = 0;
    int seccomp = -1;
};

ProcStatus read_proc_status(uint32_t pid) {
    ProcStatus ps;
    std::string path = "/proc/" + std::to_string(pid) + "/status";
    std::ifstream ifs(path);
    if (!ifs.is_open()) return ps;
    ps.exists = true;
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.compare(0, 4, "Uid:") == 0) {
            unsigned int ruid = 0;
            if (std::sscanf(line.c_str() + 4, "%u", &ruid) == 1) {
                ps.real_uid = ruid;
            }
        } else if (line.compare(0, 8, "Seccomp:") == 0) {
            int sc = -1;
            if (std::sscanf(line.c_str() + 8, "%d", &sc) == 1) {
                ps.seccomp = sc;
            }
        }
    }
    return ps;
}

bool find_vma_for_ptr(uintptr_t addr, uintptr_t& out_start, size_t& out_size, std::string& out_path) {
    std::ifstream ifs("/proc/self/maps");
    if (!ifs.is_open()) return false;
    std::string line;
    while (std::getline(ifs, line)) {
        unsigned long long s = 0, e = 0, off = 0;
        char perms[8] = {};
        int n = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %7s %llx %*x:%*x %*u %n", &s, &e, perms, &off, &n) < 4) {
            continue;
        }
        if (addr >= static_cast<uintptr_t>(s) && addr < static_cast<uintptr_t>(e)) {
            if (off != 0) return false;
            out_start = static_cast<uintptr_t>(s);
            out_size = static_cast<size_t>(e - s);
            out_path = (n > 0 && static_cast<size_t>(n) < line.size()) ? trim(line.substr(static_cast<size_t>(n))) : "";
            return !out_path.empty();
        }
    }
    return false;
}

bool prepare_patched_prop_file(const std::string& orig_path,
                               const std::string& target_mfr,
                               const std::vector<PatchEntry>& entries,
                               BindPair& out_pair) {
    if (orig_path.compare(0, 20, "/dev/__properties__/") != 0) {
        append_runtime_log("REJECT patch: unexpected path " + orig_path);
        return false;
    }

    int rfd = ::open(orig_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (rfd < 0) {
        append_runtime_log("ERR open orig_path failed: " + orig_path);
        return false;
    }
    struct stat st {};
    if (::fstat(rfd, &st) != 0 || st.st_size < 128 || st.st_size > 16 * 1024 * 1024) {
        ::close(rfd);
        return false;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(st.st_size));
    bool rok = read_all(rfd, buf.data(), buf.size());
    ::close(rfd);
    if (!rok) return false;

    int patched_count = 0;
    for (const auto& e : entries) {
        if (proppatch::patch_prop_in_buffer(buf.data(), buf.size(), e.offset, e.prop_name, target_mfr)) {
            patched_count++;
        }
    }
    if (patched_count == 0) {
        append_runtime_log("ERR patch_prop_in_buffer matched 0 entries in " + orig_path);
        return false;
    }

    char hashed_name[64];
    std::snprintf(hashed_name, sizeof(hashed_name), "/dev/__properties__/.p_%016llx",
                  static_cast<unsigned long long>(fnv1a_64(orig_path)));
    std::string dst_path(hashed_name);
    std::string tmp_path = dst_path + ".tmp";

    int wfd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0444);
    if (wfd < 0) {
        append_runtime_log("ERR create tmp prop file failed: errno=" + std::to_string(errno));
        return false;
    }
    bool wok = write_all(wfd, buf.data(), buf.size());
    ::close(wfd);
    if (!wok) {
        ::unlink(tmp_path.c_str());
        return false;
    }

    ::chmod(tmp_path.c_str(), 0444);
    ::chown(tmp_path.c_str(), 0, 0);
    copy_selinux_xattr(orig_path, tmp_path);

    if (::rename(tmp_path.c_str(), dst_path.c_str()) != 0) {
        ::unlink(tmp_path.c_str());
        append_runtime_log("ERR rename tmp prop file failed: errno=" + std::to_string(errno));
        return false;
    }
    copy_selinux_xattr(orig_path, dst_path);

    out_pair.orig_path = orig_path;
    out_pair.dst_path = dst_path;
    out_pair.patched_count = patched_count;
    return true;
}

// Runs in a double-forked root worker AFTER preAppSpecialize returns.
// Waits until SpecializeCommon + MountEmulatedStorage + setresuid + KSU/ZygiskSU umount
// have ALL finished, then bind-mounts the patched property areas into the app's final mount namespace.
void run_post_specialize_bind_worker(uint32_t child_pid,
                                     uint32_t target_uid,
                                     const std::string& zygote_ns,
                                     const std::string& self_ns,
                                     const std::string& target_mfr,
                                     const std::vector<BindPair>& pairs) {
    std::string child_ns_path = "/proc/" + std::to_string(child_pid) + "/ns/mnt";
    bool ready = false;
    int uid_matched_ms = -1;
    std::string final_ns;

    for (int elapsed = 0; elapsed < 3000; ++elapsed) {
        ProcStatus ps = read_proc_status(child_pid);
        if (!ps.exists) {
            append_runtime_log("WORKER pid=" + std::to_string(child_pid) + " exited before specialize");
            return;
        }
        std::string cur_ns = read_ns_link(child_ns_path);
        bool uid_ok = (ps.real_uid == target_uid);
        bool ns_ok = (!cur_ns.empty() && cur_ns != zygote_ns && cur_ns != self_ns);
        if (uid_ok && ns_ok) {
            if (uid_matched_ms < 0) uid_matched_ms = elapsed;
            // Seccomp=2 is installed near the very end of SpecializeCommon
            if (ps.seccomp == 2 || (elapsed - uid_matched_ms) >= 20) {
                final_ns = cur_ns;
                ready = true;
                break;
            }
        }
        ::usleep(1000);
    }

    if (!ready) {
        append_runtime_log("GUARD timeout pid=" + std::to_string(child_pid) +
                           " uid=" + std::to_string(target_uid) + " waiting for private final mnt ns");
        return;
    }

    // Perform setns + bind-mount in a short-lived child so this worker stays in companion's mnt ns for logging
    pid_t mounter = ::fork();
    if (mounter < 0) {
        append_runtime_log("ERR fork mounter failed pid=" + std::to_string(child_pid));
        return;
    }
    if (mounter == 0) {
        int nsfd = ::open(child_ns_path.c_str(), O_RDONLY | O_CLOEXEC);
        if (nsfd < 0) ::_exit(10);
        if (::setns(nsfd, CLONE_NEWNS) != 0) {
            ::close(nsfd);
            ::_exit(11);
        }
        ::close(nsfd);

        int ok_cnt = 0;
        for (const auto& bp : pairs) {
            if (::mount(bp.dst_path.c_str(), bp.orig_path.c_str(), nullptr, MS_BIND, nullptr) != 0) {
                continue;
            }
            ::mount(nullptr, bp.orig_path.c_str(), nullptr, MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr);
            ok_cnt++;
        }
        ::_exit(ok_cnt == static_cast<int>(pairs.size()) ? 0 : 12);
    }

    int wstatus = 0;
    while (::waitpid(mounter, &wstatus, 0) < 0) {
        if (errno != EINTR) return;
    }
    int code = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
    if (code == 0) {
        append_runtime_log("OK post-bind pid=" + std::to_string(child_pid) +
                           " mfr=" + target_mfr +
                           " areas=" + std::to_string(pairs.size()) +
                           " ns=" + final_ns);
    } else {
        append_runtime_log("ERR post-bind mounter pid=" + std::to_string(child_pid) +
                           " exit=" + std::to_string(code));
    }
}

void companion_handler(int fd) {
    uint8_t cmd = 0;
    if (!recv_u8(fd, cmd) || cmd != kCmdQuery) return;

    uint32_t pid = 0, uid = 0;
    std::string nice_name;
    if (!recv_u32(fd, pid) || !recv_u32(fd, uid) || !recv_str(fd, nice_name)) return;

    ModuleConfig cfg = load_config();
    if (!cfg.enabled || !matches_target(nice_name, cfg.targets)) {
        send_u8(fd, 0);
        return;
    }

    std::string src;
    std::string mfr = resolve_target_manufacturer(cfg, src);
    if (mfr.empty() || mfr.size() >= proppatch::kPropValueMax) {
        append_runtime_log("SKIP " + nice_name + ": no valid manufacturer resolved (mode=" + cfg.mfr_mode + ")");
        send_u8(fd, 0);
        return;
    }

    append_runtime_log("MATCH " + nice_name + " (pid=" + std::to_string(pid) +
                       " uid=" + std::to_string(uid) + ") -> mfr=" + mfr +
                       " src=" + src + " patch_mode=" + std::to_string(cfg.patch_mode));

    if (!send_u8(fd, 1) || !send_u8(fd, cfg.patch_mode) || !send_str(fd, mfr)) return;

    if (!recv_u8(fd, cmd) || cmd != kCmdSchedulePostBind) return;

    uint32_t child_pid = 0, target_uid = 0, area_count = 0;
    std::string req_mfr;
    if (!recv_u32(fd, child_pid) || !recv_u32(fd, target_uid) ||
        !recv_str(fd, req_mfr) || !recv_u32(fd, area_count) || area_count == 0 || area_count > 16) {
        send_u8(fd, 0);
        return;
    }

    std::vector<BindPair> prepared_pairs;
    for (uint32_t a = 0; a < area_count; ++a) {
        std::string orig_path;
        uint32_t entry_count = 0;
        if (!recv_str(fd, orig_path) || !recv_u32(fd, entry_count) || entry_count == 0 || entry_count > 16) {
            send_u8(fd, 0);
            return;
        }
        std::vector<PatchEntry> entries;
        entries.reserve(entry_count);
        for (uint32_t i = 0; i < entry_count; ++i) {
            PatchEntry e;
            if (!recv_u32(fd, e.offset) || !recv_str(fd, e.prop_name)) {
                send_u8(fd, 0);
                return;
            }
            entries.push_back(std::move(e));
        }
        BindPair bp;
        if (prepare_patched_prop_file(orig_path, req_mfr, entries, bp)) {
            prepared_pairs.push_back(std::move(bp));
        }
    }

    if (prepared_pairs.empty()) {
        send_u8(fd, 0);
        return;
    }

    std::string self_ns = read_ns_link("/proc/self/ns/mnt");
    std::string zygote_ns = read_ns_link("/proc/" + std::to_string(child_pid) + "/ns/mnt");

    // Double-fork background worker so companion returns immediately before SpecializeCommon starts
    pid_t p1 = ::fork();
    if (p1 == 0) {
        pid_t p2 = ::fork();
        if (p2 == 0) {
            ::close(fd);
            run_post_specialize_bind_worker(child_pid, target_uid, zygote_ns, self_ns, req_mfr, prepared_pairs);
            ::_exit(0);
        }
        ::_exit(0);
    } else if (p1 > 0) {
        int st = 0;
        while (::waitpid(p1, &st, 0) < 0 && errno == EINTR) {}
        send_u8(fd, 1);
    } else {
        send_u8(fd, 0);
    }
}

bool verify_fd_has_patched_values(int fd, const VmaTarget& vma, const std::string& expected_mfr) {
    if (vma.entries.empty()) return false;
    for (const auto& e : vma.entries) {
        char buf[proppatch::kPropValueMax] = {};
        ssize_t r = ::pread(fd, buf, sizeof(buf) - 1, static_cast<off_t>(e.offset + 4));
        if (r <= 0) return false;
        buf[sizeof(buf) - 1] = '\0';
        if (expected_mfr != buf) return false;
    }
    return true;
}

bool apply_mmap_only_fallback(const VmaTarget& vma, const std::string& target_mfr) {
    std::vector<uint8_t> buf(vma.size);
    std::memcpy(buf.data(), reinterpret_cast<const void*>(vma.start), vma.size);
    int patched = 0;
    for (const auto& e : vma.entries) {
        if (proppatch::patch_prop_in_buffer(buf.data(), buf.size(), e.offset, e.prop_name, target_mfr)) {
            patched++;
        }
    }
    if (patched == 0) return false;

    void* mapped = ::mmap(reinterpret_cast<void*>(vma.start), vma.size,
                          PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (mapped == MAP_FAILED) return false;
    std::memcpy(mapped, buf.data(), vma.size);
    ::mprotect(mapped, vma.size, PROT_READ);
    return true;
}

class DuckRkpSpoofModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        if (!args || !args->nice_name) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        if (args->is_child_zygote && *args->is_child_zygote) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        int app_id = args->uid % 100000;
        if (app_id >= 90000) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        const char* raw_name = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (!raw_name) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        std::string nice_name(raw_name);
        env_->ReleaseStringUTFChars(args->nice_name, raw_name);

        int cfd = api_->connectCompanion();
        if (cfd < 0) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        uint8_t status = 0;
        uint8_t patch_mode = kPatchModeBindAndMmap;
        std::string target_mfr;

        bool qok = send_u8(cfd, kCmdQuery) &&
                   send_u32(cfd, static_cast<uint32_t>(::getpid())) &&
                   send_u32(cfd, static_cast<uint32_t>(args->uid)) &&
                   send_str(cfd, nice_name) &&
                   recv_u8(cfd, status);

        if (!qok || status != 1) {
            ::close(cfd);
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        if (!recv_u8(cfd, patch_mode) || !recv_str(cfd, target_mfr) || target_mfr.empty()) {
            ::close(cfd);
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        matched_ = true;
        patch_mode_ = patch_mode;
        target_mfr_ = target_mfr;

        static const char* kTargetProps[] = {
            "ro.product.manufacturer",
            "ro.product.manufacturer_for_attestation"
        };

        std::map<uintptr_t, VmaTarget> vma_map;
        for (const char* prop_name : kTargetProps) {
            const prop_info* pi = __system_property_find(prop_name);
            if (!pi) continue;
            uintptr_t pi_addr = reinterpret_cast<uintptr_t>(pi);
            uintptr_t v_start = 0;
            size_t v_size = 0;
            std::string v_path;
            if (!find_vma_for_ptr(pi_addr, v_start, v_size, v_path)) continue;
            if (v_path.compare(0, 20, "/dev/__properties__/") != 0) continue;

            auto& vt = vma_map[v_start];
            if (vt.start == 0) {
                vt.start = v_start;
                vt.size = v_size;
                vt.path = v_path;
            }
            PatchEntry pe;
            pe.offset = static_cast<uint32_t>(pi_addr - v_start);
            pe.prop_name = prop_name;
            vt.entries.push_back(std::move(pe));
        }

        vma_targets_.clear();
        for (auto& kv : vma_map) {
            vma_targets_.push_back(std::move(kv.second));
        }

        if (patch_mode_ == kPatchModeBindAndMmap && !vma_targets_.empty()) {
            bool ok = send_u8(cfd, kCmdSchedulePostBind) &&
                      send_u32(cfd, static_cast<uint32_t>(::getpid())) &&
                      send_u32(cfd, static_cast<uint32_t>(args->uid)) &&
                      send_str(cfd, target_mfr_) &&
                      send_u32(cfd, static_cast<uint32_t>(vma_targets_.size()));
            for (const auto& vt : vma_targets_) {
                if (!ok) break;
                ok = send_str(cfd, vt.path) && send_u32(cfd, static_cast<uint32_t>(vt.entries.size()));
                for (const auto& e : vt.entries) {
                    if (!ok) break;
                    ok = send_u32(cfd, e.offset) && send_str(cfd, e.prop_name);
                }
            }
            uint8_t sched_ok = 0;
            if (ok && recv_u8(cfd, sched_ok) && sched_ok == 1) {
                post_bind_scheduled_ = true;
            }
        } else {
            send_u8(cfd, kCmdDone);
        }

        ::close(cfd);
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs*) override {
        if (matched_ && !target_mfr_.empty()) {
            // Wait briefly for the post-specialize root worker to finish bind-mounting
            // into our final mount namespace, then MAP_FIXED the bind-mounted FD over Bionic's VMA.
            for (const auto& vma : vma_targets_) {
                bool done = false;
                if (patch_mode_ == kPatchModeBindAndMmap && post_bind_scheduled_) {
                    for (int attempt = 0; attempt < 200; ++attempt) {
                        int pfd = ::open(vma.path.c_str(), O_RDONLY | O_CLOEXEC);
                        if (pfd >= 0) {
                            if (verify_fd_has_patched_values(pfd, vma, target_mfr_)) {
                                void* m = ::mmap(reinterpret_cast<void*>(vma.start), vma.size,
                                                 PROT_READ, MAP_SHARED | MAP_FIXED, pfd, 0);
                                ::close(pfd);
                                if (m != MAP_FAILED) {
                                    done = true;
                                }
                                break;
                            }
                            ::close(pfd);
                        }
                        ::usleep(2000);
                    }
                }
                if (!done) {
                    LOGW("Falling back to mmap_only for %s", vma.path.c_str());
                    apply_mmap_only_fallback(vma, target_mfr_);
                }
            }

            if (env_) {
                jclass build_cls = env_->FindClass("android/os/Build");
                if (env_->ExceptionCheck()) env_->ExceptionClear();
                if (build_cls) {
                    jstring j_mfr = env_->NewStringUTF(target_mfr_.c_str());
                    if (env_->ExceptionCheck()) env_->ExceptionClear();
                    if (j_mfr) {
                        static const char* kBuildFields[] = {
                            "MANUFACTURER",
                            "MANUFACTURER_FOR_ATTESTATION"
                        };
                        for (const char* fname : kBuildFields) {
                            jfieldID fid = env_->GetStaticFieldID(build_cls, fname, "Ljava/lang/String;");
                            if (env_->ExceptionCheck()) {
                                env_->ExceptionClear();
                                continue;
                            }
                            if (fid) {
                                env_->SetStaticObjectField(build_cls, fid, j_mfr);
                                if (env_->ExceptionCheck()) env_->ExceptionClear();
                            }
                        }
                        env_->DeleteLocalRef(j_mfr);
                    }
                    env_->DeleteLocalRef(build_cls);
                }
            }
            LOGI("Post-specialize RKP alignment complete: %s", target_mfr_.c_str());
        }
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs*) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void postServerSpecialize(const zygisk::ServerSpecializeArgs*) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

private:
    zygisk::Api* api_ = nullptr;
    JNIEnv* env_ = nullptr;
    bool matched_ = false;
    bool post_bind_scheduled_ = false;
    uint8_t patch_mode_ = kPatchModeBindAndMmap;
    std::string target_mfr_;
    std::vector<VmaTarget> vma_targets_;
};

} // namespace

REGISTER_ZYGISK_MODULE(DuckRkpSpoofModule)
REGISTER_ZYGISK_COMPANION(companion_handler)
