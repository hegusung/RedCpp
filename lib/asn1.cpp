#include "asn1.h"
#include <limits>
#include <utility>
#include <algorithm>
#include <stdexcept>

using Bytes = std::vector<std::uint8_t>;
using Node = Asn1;
namespace {
constexpr std::size_t MaxDepth = 64;
constexpr std::size_t MaxNodes = 100000;
constexpr std::size_t MaxBytes = 16 * 1024 * 1024;

bool parse(const std::uint8_t* in, std::size_t& p, std::size_t end,
           Node& n, std::size_t depth, std::size_t& count) {
    if (depth >= MaxDepth || ++count > MaxNodes || p >= end) return false;
    auto b = in[p++];
    n.cls = static_cast<int>(b >> 6);
    n.constructed = (b & 0x20) != 0;
    n.tag = b & 31;
    if (n.tag == 31) {
        n.tag = 0;
        if (p >= end || (in[p] & 127) == 0) return false;
        do {
            if (p >= end) return false;
            b = in[p++];
            if (n.tag > ((std::numeric_limits<int>::max)() >> 7)) return false;
            n.tag = (n.tag << 7) | (b & 127);
        } while (b & 128);
        if (n.tag < 31) return false;
    }
    if (n.cls == 0 && n.tag == 0) return false;
    if (p >= end) return false;
    b = in[p++];
    std::size_t len = b;
    if (b & 128) {
        auto k = static_cast<std::size_t>(b & 127);
        if (!k || k > sizeof(len) || k > end - p || in[p] == 0) return false;
        len = 0;
        while (k--) len = (len << 8) | in[p++];
        if (len < 128) return false;
    }
    if (len > end - p) return false;
    const auto stop = p + len;
    if (n.constructed) {
        while (p < stop) {
            Node child;
            if (!parse(in, p, stop, child, depth + 1, count)) return false;
            n.sub.push_back(std::move(child));
        }
    } else {
        n.data.assign(in + p, in + stop);
        p = stop;
    }
    return true;
}

void appendLength(Bytes& out, std::size_t len) {
    if (len < 128) { out.push_back(static_cast<std::uint8_t>(len)); return; }
    std::uint8_t buf[sizeof(len)];
    std::size_t k = 0;
    while (len) { buf[k++] = static_cast<std::uint8_t>(len); len >>= 8; }
    out.push_back(static_cast<std::uint8_t>(128 | k));
    while (k) out.push_back(buf[--k]);
}

bool emit(const Node& n, Bytes& out, std::size_t depth, std::size_t& count) {
    if (depth >= MaxDepth || ++count > MaxNodes || static_cast<unsigned>(n.cls) > 3 || n.tag < 0) return false;
    if (n.cls == 0 && n.tag == 0) return false;
    if ((n.constructed && !n.data.empty()) || (!n.constructed && !n.sub.empty())) return false;
    Bytes content;
    if (n.constructed) {
        for (const auto& child : n.sub)
            if (!emit(child, content, depth + 1, count)) return false;
    }
    const auto& payload = n.constructed ? content : n.data;
    if (payload.size() > MaxBytes) return false;
    Bytes header;
    auto prefix = static_cast<std::uint8_t>((static_cast<unsigned>(n.cls) << 6) | (n.constructed ? 32 : 0));
    if (n.tag < 31) header.push_back(static_cast<std::uint8_t>(prefix | n.tag));
    else {
        header.push_back(prefix | 31);
        std::uint8_t buf[5]; std::size_t k = 0; auto tag = n.tag;
        do { buf[k++] = static_cast<std::uint8_t>(tag & 127); tag >>= 7; } while (tag);
        while (k) { --k; header.push_back(buf[k] | (k ? 128 : 0)); }
    }
    appendLength(header, payload.size());
    if (header.size() + payload.size() > MaxBytes - out.size()) return false;
    out.insert(out.end(), header.begin(), header.end());
    out.insert(out.end(), payload.begin(), payload.end());
    return true;
}
}

bool DerDecode(const Bytes& input, Node& output) {
    return DerDecode(input.data(), input.size(), output);
}
bool DerEncode(const Node& input, Bytes& output) {
    Bytes temp; std::size_t count = 0;
    if (!emit(input, temp, 0, count)) return false;
    output = std::move(temp);
    return true;
}

void Asn1::clear() {
    *this = Asn1{};
}

bool DerDecode(const std::uint8_t* data, std::size_t len, Asn1& root) {
    if (!data || !len || len > MaxBytes) return false;
    Node temp; std::size_t p = 0, count = 0;
    if (!parse(data, p, len, temp, 0, count) || p != len) return false;
    root = std::move(temp);
    return true;
}

namespace {
bool primitive(const Asn1& n, int tag) {
    return n.cls == 0 && !n.constructed && n.tag == tag;
}
bool scalar(std::wstring& s, std::uint32_t cp) {
    if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
    if (sizeof(wchar_t) == 2 && cp > 0xffff) {
        cp -= 0x10000;
        s.push_back(static_cast<wchar_t>(0xd800 + (cp >> 10)));
        s.push_back(static_cast<wchar_t>(0xdc00 + (cp & 1023)));
    } else s.push_back(static_cast<wchar_t>(cp));
    return true;
}
}
bool Asn1::GetInteger(std::int64_t& out) const {
    if (!primitive(*this, 2) || data.empty() || data.size() > 8) return false;
    if (data.size() > 1 && ((data[0] == 0 && !(data[1]&128)) || (data[0] == 255 && (data[1]&128)))) return false;
    std::uint64_t u = (data[0]&128) ? UINT64_MAX : 0;
    for (auto b : data) u = (u << 8) | b;
    out = u <= INT64_MAX ? static_cast<std::int64_t>(u) : -1 - static_cast<std::int64_t>(~u);
    return true;
}
bool Asn1::GetOctetString(Bytes& out) const {
    if (!primitive(*this, 4)) return false;
    out = data; return true;
}
bool Asn1::GetBoolean(bool& out) const {
    if (!primitive(*this, 1) || data.size() != 1 || (data[0] != 0 && data[0] != 255)) return false;
    out = data[0] != 0; return true;
}
bool Asn1::GetStringW(std::wstring& out) const {
    if (cls != 0 || constructed) return false;
    std::wstring tmp;
    if (tag == 12) {
        for (std::size_t i=0; i<data.size();) {
            auto b=data[i++]; std::uint32_t cp=b, min=0; unsigned k=0;
            if (b < 128) {}
            else if ((b&224)==192) { cp=b&31; k=1; min=128; }
            else if ((b&240)==224) { cp=b&15; k=2; min=2048; }
            else if ((b&248)==240) { cp=b&7; k=3; min=65536; }
            else return false;
            if (k>data.size()-i) return false;
            while(k--) { auto c=data[i++]; if ((c&192)!=128) return false; cp=(cp<<6)|(c&63); }
            if (cp<min || !scalar(tmp,cp)) return false;
        }
    } else if (tag==28 || tag==30) {
        std::size_t width=tag==28?4:2;
        if (data.size()%width) return false;
        for (std::size_t i=0;i<data.size();i+=width) {
            std::uint32_t cp=0; for(std::size_t j=0;j<width;++j) cp=(cp<<8)|data[i+j];
            if (!scalar(tmp,cp)) return false;
        }
    } else if (tag==18 || tag==19 || tag==22 || tag==23 || tag==24 || tag==26 || tag==27) {
        for (auto b : data) {
            if (b >= 128) return false;
            const bool digit = b >= '0' && b <= '9';
            const bool letter = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');
            if (tag == 18 && !digit && b != ' ') return false;
            if (tag == 19 && !digit && !letter &&
                std::string(" '()+,-./:=?").find(static_cast<char>(b)) == std::string::npos) return false;
            if (tag == 26 && (b < 32 || b > 126)) return false;
            tmp.push_back(static_cast<wchar_t>(b));
        }
    } else return false;
    out.swap(tmp); return true;
}
bool WideToUtf8(const std::wstring& w, std::string& out) {
    static_assert(sizeof(wchar_t) == 2 || sizeof(wchar_t) == 4, "Unsupported wchar_t width");
    std::string s;
    for (std::size_t i = 0; i < w.size(); ++i) {
        std::uint32_t cp = sizeof(wchar_t) == 2
            ? static_cast<std::uint16_t>(w[i]) : static_cast<std::uint32_t>(w[i]);
        if (sizeof(wchar_t) == 2 && cp >= 0xd800 && cp <= 0xdbff) {
            if (i + 1 == w.size()) return false;
            const auto low = static_cast<std::uint16_t>(w[++i]);
            if (low < 0xdc00 || low > 0xdfff) return false;
            cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
        }
        if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
        if (cp < 128) s.push_back(static_cast<char>(cp));
        else if (cp < 2048) {
            s.push_back(static_cast<char>(192 | (cp >> 6)));
            s.push_back(static_cast<char>(128 | (cp & 63)));
        } else if (cp < 65536) {
            s.push_back(static_cast<char>(224 | (cp >> 12)));
            s.push_back(static_cast<char>(128 | ((cp >> 6) & 63)));
            s.push_back(static_cast<char>(128 | (cp & 63)));
        } else {
            s.push_back(static_cast<char>(240 | (cp >> 18)));
            s.push_back(static_cast<char>(128 | ((cp >> 12) & 63)));
            s.push_back(static_cast<char>(128 | ((cp >> 6) & 63)));
            s.push_back(static_cast<char>(128 | (cp & 63)));
        }
    }
    out.swap(s); return true;
}
bool Asn1::GetString(std::string& out) const {
    std::wstring w;
    return GetStringW(w) && WideToUtf8(w, out);
}
std::string Asn1::GetHex() const {
    std::string s; const char* digits="0123456789ABCDEF";
    for(auto b:data) { s.push_back(digits[b>>4]); s.push_back(digits[b&15]); } return s;
}
std::wstring Asn1::GetHexW() const { auto s=GetHex(); return std::wstring(s.begin(),s.end()); }
std::size_t Asn1::GetLength() const { return data.size(); }
bool Asn1::GetOID(std::string& out) const {
    if (!primitive(*this,6) || data.empty()) return false;
    std::string s; std::size_t i=0; bool first=true;
    while(i<data.size()) {
        if(data[i]==128) return false;
        std::uint64_t v=0; std::uint8_t b;
        do { if(i==data.size() || v>(UINT64_MAX>>7)) return false; b=data[i++]; v=(v<<7)|(b&127); } while(b&128);
        if(first) { unsigned a=v<40?0:v<80?1:2; s=std::to_string(a)+"."+std::to_string(v-40*a); first=false; }
        else s+="."+std::to_string(v);
    }
    out.swap(s); return true;
}

const Asn1* Asn1::FindChild(int childClass, int childTag) const noexcept {
    for (const auto& child : sub)
        if (child.cls == childClass && child.tag == childTag) return &child;
    return nullptr;
}
const Asn1* Asn1::FindCtx(int childTag) const noexcept {
    return FindChild(2, childTag);
}
const Asn1* FindCtx(const Asn1& parent, int tag) noexcept {
    return parent.FindCtx(tag);
}
bool Asn1Integer(const Asn1& n, std::int64_t& out) { return n.GetInteger(out); }
long Asn1Integer(const Asn1& n) { return n.GetInteger(); }
bool ParseAsn(const AsnBytes& input, Asn1& root) { return DerDecode(input, root); }

long Asn1::GetInteger() const {
    if (cls != 0 || constructed || tag != 2 || data.empty())
        throw std::invalid_argument("Not an ASN.1 INTEGER");
    if (data.size() > 1 && ((data[0] == 0 && !(data[1] & 128)) ||
        (data[0] == 255 && (data[1] & 128))))
        throw std::invalid_argument("Nonminimal ASN.1 INTEGER");
    std::int64_t v = 0;
    if (!GetInteger(v) || v < (std::numeric_limits<long>::min)() ||
        v > (std::numeric_limits<long>::max)())
        throw std::out_of_range("ASN.1 INTEGER outside long range");
    return static_cast<long>(v);
}
AsnBytes Asn1::GetOctetString() const {
    AsnBytes v;
    if (!GetOctetString(v)) throw std::invalid_argument("Not an OCTET STRING");
    return v;
}
std::string Asn1::GetString() const {
    std::string v;
    if (!GetString(v)) throw std::invalid_argument("Unsupported or invalid ASN.1 string");
    return v;
}
std::wstring Asn1::GetStringW() const {
    std::wstring v;
    if (!GetStringW(v)) throw std::invalid_argument("Unsupported or invalid ASN.1 string");
    return v;
}

namespace {
bool appendBounded(Bytes& out, const Bytes& v) {
    if (out.size() > MaxBytes || v.size() > MaxBytes - out.size()) return false;
    out.insert(out.end(), v.begin(), v.end());
    return true;
}
}
bool DerEncodeLength(AsnBytes& out, std::size_t len) {
    if (len > MaxBytes) return false;
    Bytes temp;
    appendLength(temp, len);
    return appendBounded(out, temp);
}
bool DerAppendTLV(AsnBytes& out, std::uint8_t identifier, const AsnBytes& content) {
    if ((identifier & 31) == 31 || (identifier & 0xdf) == 0 || content.size() > MaxBytes) return false;
    Bytes temp{identifier};
    appendLength(temp, content.size());
    if (!appendBounded(temp, content)) return false;
    return appendBounded(out, temp);
}
bool DerAppendContext(AsnBytes& out, int tag, const AsnBytes& content) {
    if (tag < 0 || tag >= 31) return false;
    return DerAppendTLV(out, static_cast<std::uint8_t>(0xa0 | tag), content);
}
bool DerAppendInteger(AsnBytes& out, std::int64_t value) {
    const auto u = static_cast<std::uint64_t>(value);
    Bytes content;
    for (int i = 7; i >= 0; --i)
        content.push_back(static_cast<std::uint8_t>(u >> (8 * i)));
    std::size_t first = 0;
    while (first + 1 < content.size() &&
        ((content[first] == 0 && !(content[first + 1] & 128)) ||
         (content[first] == 255 && (content[first + 1] & 128)))) ++first;
    content.erase(content.begin(), content.begin() + static_cast<std::ptrdiff_t>(first));
    return DerAppendTLV(out, 2, content);
}
bool DerAppendGeneralString(AsnBytes& out, const std::string& ascii) {
    if (ascii.size() > MaxBytes) return false;
    for (unsigned char c : ascii) if (c >= 128) return false;
    return DerAppendTLV(out, 27, Bytes(ascii.begin(), ascii.end()));
}
std::wstring BytesToHex(const AsnBytes& bytes) {
    std::wstring s;
    const wchar_t* digits = L"0123456789ABCDEF";
    for (auto b : bytes) {
        s.push_back(digits[b >> 4]); s.push_back(digits[b & 15]);
    }
    return s;
}
