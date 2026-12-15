// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "stm32-image-format.hpp"
#include "openssl-keys.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>

// Shared header definitions for v2.0 and v2.2.
class STM32ImageFormatV2Common : public STM32ImageFormat {
public:
    static constexpr std::size_t PUBLIC_KEY_COUNT = OpenSslKeys::PUBLIC_KEY_COUNT;
    static constexpr std::size_t HEADER_SIZE = 512;
    static constexpr std::size_t SIGNATURE_SIZE = 64;

protected:
    struct STM32AuthenticationExtensionV2Common {
        uint32_t extension_type;
        uint32_t extension_length;
        uint32_t public_key_index;
        uint32_t public_key_count;
        uint32_t ecdsa_algorithm;
        unsigned char ecdsa_public_key[OpenSslKeys::PUBLIC_KEY_SIZE];
        unsigned char public_key_hashes[PUBLIC_KEY_COUNT][SHA256_DIGEST_LENGTH];
    } __attribute__((packed));

    struct STM32DecryptionExtensionV2Common {
        uint32_t extension_type;
        uint32_t extension_length;
        uint32_t key_size;
        uint32_t derivation_constant;
        unsigned char plaintext_hash[16];
    } __attribute__((packed));

    struct STM32PaddingExtensionHeaderV2Common {
        uint32_t extension_type;
        uint32_t extension_length;
        // Variable-length zero padding follows this fixed prefix.
    } __attribute__((packed));

    struct STM32PaddingExtensionV2Common {
        STM32PaddingExtensionHeaderV2Common header;
    };

    // Logical representation; optional extensions are packed separately on disk.
    template <typename BaseHeader>
    struct STM32HeaderV2Common {
        BaseHeader base_header;
        std::optional<STM32AuthenticationExtensionV2Common> authentication_extension;
        std::optional<STM32DecryptionExtensionV2Common> decryption_extension;
        STM32PaddingExtensionV2Common padding_extension;
    };

    static_assert(sizeof(STM32AuthenticationExtensionV2Common) == 340);
    static_assert(sizeof(STM32DecryptionExtensionV2Common) == 32);
    static_assert(sizeof(STM32PaddingExtensionHeaderV2Common) == 8);
};
