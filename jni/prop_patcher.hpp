#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace proppatch {

static constexpr uint32_t kPropAreaMagic = 0x504f5250u;
static constexpr uint32_t kLongFlag = 1u << 16;
static constexpr size_t kPropValueMax = 92;

struct PropInfoRaw {
    uint32_t serial;
    char value[kPropValueMax];
    char name[1];
};

static_assert(offsetof(PropInfoRaw, serial) == 0, "serial offset mismatch");
static_assert(offsetof(PropInfoRaw, value) == 4, "value offset mismatch");
static_assert(offsetof(PropInfoRaw, name) == 96, "name offset mismatch");

inline bool patch_prop_in_buffer(uint8_t* buf, size_t buf_size, size_t offset,
                                 const std::string& prop_name, const std::string& new_value) {
    if (!buf || buf_size < 128) return false;
    if (new_value.empty() || new_value.size() >= kPropValueMax) return false;

    uint32_t magic = 0;
    std::memcpy(&magic, buf + 8, sizeof(magic));
    if (magic != kPropAreaMagic) return false;

    size_t min_needed = offset + 96 + prop_name.size() + 1;
    if (offset < 128 || min_needed > buf_size) return false;

    auto* pi = reinterpret_cast<PropInfoRaw*>(buf + offset);
    if ((pi->serial & kLongFlag) != 0) return false;

    if (std::memcmp(pi->name, prop_name.c_str(), prop_name.size() + 1) != 0) return false;

    uint32_t old_len = pi->serial >> 24;
    if (old_len >= kPropValueMax) return false;
    if (pi->value[old_len] != '\0') return false;
    if (std::strlen(pi->value) != old_len) return false;

    std::memset(pi->value, 0, kPropValueMax);
    std::memcpy(pi->value, new_value.data(), new_value.size());
    pi->value[new_value.size()] = '\0';

    uint32_t low_counter = ((pi->serial & 0x0000FFFEu) + 2u) & 0x0000FFFEu;
    pi->serial = (static_cast<uint32_t>(new_value.size()) << 24) | low_counter;
    return true;
}

} // namespace proppatch
