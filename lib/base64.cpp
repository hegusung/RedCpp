#include "base64.h"

const std::string BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Function to encode a string to Base64
std::string base64_encode(const std::string& input) {
    std::string encoded;
    int val = 0;
    int bits = -6;
    const unsigned int mask = 0x3F;

    for (unsigned char c : input) {
        val = (val << 8) + c;
        bits += 8;

        while (bits >= 0) {
            encoded.push_back(BASE64_CHARS[(val >> bits) & mask]);
            bits -= 6;
        }
    }

    if (bits > -6) {
        encoded.push_back(BASE64_CHARS[((val << 8) >> (bits + 8)) & mask]);
    }

    while (encoded.size() % 4) {
        encoded.push_back('=');
    }

    return encoded;
}

// Function to decode a Base64 string
std::string base64_decode(const std::string& encoded) {
    std::string decoded;
    int val = 0;
    int bits = -8;
    int index[256] = {0};

    // Build decoding table
    for (int i = 0; i < 64; i++) {
        index[(unsigned char)BASE64_CHARS[i]] = i;
    }

    for (unsigned char c : encoded) {
        if (c == '=') break; // Ignore padding
        val = (val << 6) + index[c];
        bits += 6;

        if (bits >= 0) {
            decoded.push_back((val >> bits) & 0xFF);
            bits -= 8;
        }
    }

    return decoded;
}
