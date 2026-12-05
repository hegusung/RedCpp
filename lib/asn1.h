#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Standalone structural DER codec. Not a complete schema/canonical DER validator.
using AsnBytes = std::vector<std::uint8_t>;

struct Asn1 {
    int cls = 0; // 0=universal, 1=application, 2=context, 3=private
    int tag = -1;
    bool constructed = false;
    AsnBytes data; // primitive payload; empty for constructed nodes
    std::vector<Asn1> sub;

    void clear();
    // Checked accessors: false on invalid type/value, output unchanged.
    bool GetInteger(std::int64_t& out) const;
    bool GetOctetString(AsnBytes& out) const;
    bool GetString(std::string& out) const; // UTF-8
    bool GetStringW(std::wstring& out) const;
    bool GetBoolean(bool& out) const;
    bool GetOID(std::string& out) const;
    // Convenience overloads: throw std::invalid_argument or std::out_of_range.
    long GetInteger() const;
    AsnBytes GetOctetString() const;
    std::string GetString() const;
    std::wstring GetStringW() const;
    std::string GetHex() const;
    std::wstring GetHexW() const;
    std::size_t GetLength() const; // primitive payload size, zero for constructed
    // Direct child lookup, not recursive. Pointer valid until children change.
    const Asn1* FindChild(int childClass, int childTag) const noexcept;
    const Asn1* FindCtx(int childTag) const noexcept;
};

// Exactly one TLV; reject trailing bytes, indefinite lengths and nonminimal headers.
// Output unchanged on false. Allocation errors may propagate.
bool DerDecode(const std::uint8_t* data, std::size_t len, Asn1& root);
bool DerDecode(const AsnBytes& data, Asn1& root);
bool ParseAsn(const AsnBytes& data, Asn1& root);
bool DerEncode(const Asn1& root, AsnBytes& output);

// Generic lookup and integer helpers.
const Asn1* FindCtx(const Asn1& parent, int tag) noexcept;
bool Asn1Integer(const Asn1& n, std::int64_t& out);
long Asn1Integer(const Asn1& n);

// Incremental encoding; append to existing output. False leaves output unchanged.
// Raw TLV accepts a single identifier octet (tag number < 31), with opaque content.
// Use DerEncode for tree-based encoding including extended tags.
bool DerEncodeLength(AsnBytes& out, std::size_t len);
bool DerAppendTLV(AsnBytes& out, std::uint8_t identifier, const AsnBytes& content);
bool DerAppendContext(AsnBytes& out, int tag, const AsnBytes& content);
bool DerAppendInteger(AsnBytes& out, std::int64_t value);
bool DerAppendGeneralString(AsnBytes& out, const std::string& ascii);
std::wstring BytesToHex(const AsnBytes& bytes);
// UTF-16 (Windows) / UTF-32 (typical Unix) to UTF-8. Reject invalid Unicode.
bool WideToUtf8(const std::wstring& in, std::string& out);
