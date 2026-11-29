#pragma once

#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace rkp {

inline std::vector<uint8_t> base64_decode(const std::string& input) {
    static constexpr int8_t kTable[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-2,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };
    std::vector<uint8_t> out;
    out.reserve((input.size() * 3) / 4);
    uint32_t val = 0;
    int valb = -8;
    for (unsigned char c : input) {
        int8_t d = kTable[c];
        if (d == -1) continue;
        if (d == -2) break;
        val = (val << 6) | static_cast<uint32_t>(d);
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<uint8_t>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

class Reader {
public:
    Reader(const uint8_t* data, size_t size) : data_(data), size_(size), pos_(0) {}

    bool read_u8(uint8_t& out) {
        if (pos_ >= size_) return false;
        out = data_[pos_++];
        return true;
    }

    int peek_u8() const {
        if (pos_ >= size_) return -1;
        return data_[pos_];
    }

    bool skip(size_t n) {
        if (n > size_ - pos_) return false;
        pos_ += n;
        return true;
    }

    bool read_asn1_len(size_t& out) {
        uint8_t b = 0;
        if (!read_u8(b)) return false;
        if (b < 0x80) {
            out = b;
            return true;
        }
        size_t nb = b & 0x7Fu;
        if (nb == 0 || nb > 4) return false;
        size_t v = 0;
        for (size_t i = 0; i < nb; ++i) {
            if (!read_u8(b)) return false;
            v = (v << 8) | b;
        }
        out = v;
        return true;
    }

    bool read_cbor_arg(uint8_t ai, uint64_t& out) {
        if (ai < 24) {
            out = ai;
            return true;
        }
        size_t nb = 0;
        if (ai == 24) nb = 1;
        else if (ai == 25) nb = 2;
        else if (ai == 26) nb = 4;
        else if (ai == 27) nb = 8;
        else return false;
        uint64_t v = 0;
        for (size_t i = 0; i < nb; ++i) {
            uint8_t b = 0;
            if (!read_u8(b)) return false;
            v = (v << 8) | b;
        }
        out = v;
        return true;
    }

    bool skip_cbor(int depth = 0) {
        if (depth > 32) return false;
        uint8_t b = 0;
        if (!read_u8(b)) return false;
        uint8_t mt = b >> 5;
        uint8_t ai = b & 0x1Fu;
        if (ai == 31) {
            if (mt == 2 || mt == 3 || mt == 4) {
                while (true) {
                    int p = peek_u8();
                    if (p < 0) return false;
                    if (p == 0xFF) { pos_++; return true; }
                    if (!skip_cbor(depth + 1)) return false;
                }
            } else if (mt == 5) {
                while (true) {
                    int p = peek_u8();
                    if (p < 0) return false;
                    if (p == 0xFF) { pos_++; return true; }
                    if (!skip_cbor(depth + 1)) return false;
                    if (!skip_cbor(depth + 1)) return false;
                }
            }
            return false;
        }
        uint64_t arg = 0;
        if (!read_cbor_arg(ai, arg)) return false;
        if (mt == 0 || mt == 1 || mt == 7) {
            return true;
        } else if (mt == 2 || mt == 3) {
            if (arg > size_ - pos_) return false;
            return skip(static_cast<size_t>(arg));
        } else if (mt == 4) {
            for (uint64_t i = 0; i < arg; ++i) {
                if (!skip_cbor(depth + 1)) return false;
            }
            return true;
        } else if (mt == 5) {
            for (uint64_t i = 0; i < arg; ++i) {
                if (!skip_cbor(depth + 1)) return false;
                if (!skip_cbor(depth + 1)) return false;
            }
            return true;
        } else if (mt == 6) {
            return skip_cbor(depth + 1);
        }
        return false;
    }

    bool read_string(size_t n, std::string& out) {
        if (n > size_ - pos_) return false;
        out.assign(reinterpret_cast<const char*>(data_ + pos_), n);
        pos_ += n;
        return true;
    }

private:
    const uint8_t* data_;
    size_t size_;
    size_t pos_;
};

// Android RKP Provisioning Info OID: 1.3.6.1.4.1.11129.2.1.30
inline std::string extract_manufacturer_from_der(const std::vector<uint8_t>& der) {
    static constexpr uint8_t kRkpOid[] = {
        0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x1e
    };
    if (der.size() <= sizeof(kRkpOid)) return {};

    for (size_t i = 0; i + sizeof(kRkpOid) < der.size(); ++i) {
        if (std::memcmp(der.data() + i, kRkpOid, sizeof(kRkpOid)) != 0) continue;

        Reader r(der.data() + i + sizeof(kRkpOid), der.size() - (i + sizeof(kRkpOid)));
        if (r.peek_u8() == 0x01) {
            uint8_t tag = 0;
            size_t blen = 0;
            if (!r.read_u8(tag) || !r.read_asn1_len(blen) || !r.skip(blen)) continue;
        }
        uint8_t tag = 0;
        size_t olen = 0;
        if (!r.read_u8(tag) || tag != 0x04 || !r.read_asn1_len(olen) || olen == 0) continue;
        if (r.peek_u8() == 0x04) {
            if (!r.read_u8(tag) || !r.read_asn1_len(olen) || olen == 0) continue;
        }

        uint8_t hdr = 0;
        if (!r.read_u8(hdr) || (hdr >> 5) != 5) continue;
        uint8_t ai = hdr & 0x1Fu;
        bool indef = (ai == 31);
        uint64_t count = 1000;
        if (!indef && !r.read_cbor_arg(ai, count)) continue;

        for (uint64_t k = 0; k < count; ++k) {
            int p = r.peek_u8();
            if (p < 0) break;
            if (indef && p == 0xFF) break;
            uint8_t kmt = static_cast<uint8_t>(p) >> 5;
            uint8_t kai = static_cast<uint8_t>(p) & 0x1Fu;
            if (kmt == 0) {
                uint8_t kb = 0;
                uint64_t key_int = 0;
                if (!r.read_u8(kb) || !r.read_cbor_arg(kai, key_int)) break;
                if (key_int == 3) {
                    uint8_t vb = 0;
                    uint64_t vlen = 0;
                    if (!r.read_u8(vb) || (vb >> 5) != 3) break;
                    if (!r.read_cbor_arg(vb & 0x1Fu, vlen)) break;
                    if (vlen == 0 || vlen > 64) break;
                    std::string mfr;
                    if (!r.read_string(static_cast<size_t>(vlen), mfr)) break;
                    bool valid = true;
                    for (unsigned char ch : mfr) {
                        if (ch < 0x20 || ch > 0x7E) { valid = false; break; }
                    }
                    if (valid) return mfr;
                    break;
                } else {
                    if (!r.skip_cbor()) break;
                }
            } else {
                if (!r.skip_cbor() || !r.skip_cbor()) break;
            }
        }
    }
    return {};
}

inline std::string extract_manufacturer_from_keybox_xml(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    std::string content = oss.str();

    static const std::string kBegin = "-----BEGIN CERTIFICATE-----";
    static const std::string kEnd = "-----END CERTIFICATE-----";

    size_t pos = 0;
    while (true) {
        size_t b = content.find(kBegin, pos);
        if (b == std::string::npos) break;
        b += kBegin.size();
        size_t e = content.find(kEnd, b);
        if (e == std::string::npos) break;
        std::string b64 = content.substr(b, e - b);
        auto der = base64_decode(b64);
        std::string mfr = extract_manufacturer_from_der(der);
        if (!mfr.empty()) return mfr;
        pos = e + kEnd.size();
    }
    return {};
}

} // namespace rkp
