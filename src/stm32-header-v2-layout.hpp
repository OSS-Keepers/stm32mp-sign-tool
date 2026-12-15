// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "openssl-keys.hpp"

#include <cstddef>
#include <cstdint>

struct STM32BaseHeaderV2_0 {
    static constexpr int MINOR_VERSION = 0;

    char magic[4];
    unsigned char signature[64];
    uint32_t checksum;
    uint32_t hdr_version;
    uint32_t length;
    uint32_t entry_addr;
    uint32_t reserved[3];
    uint32_t rollback_version;
    uint32_t option_flags;
    uint32_t extensions_length;
    unsigned char padding[20];
} __attribute__((packed));

static_assert(sizeof(STM32BaseHeaderV2_0) == 128);
static_assert(offsetof(STM32BaseHeaderV2_0, padding) == 108);

struct STM32BaseHeaderV2_2 {
    static constexpr int MINOR_VERSION = 2;

    char magic[4];
    unsigned char signature[64];
    uint32_t checksum;
    uint32_t hdr_version;
    uint32_t length;
    uint32_t entry_addr;
    uint32_t reserved[3];
    uint32_t rollback_version;
    uint32_t option_flags;
    uint32_t extensions_length;
    uint32_t binary_type;
    unsigned char padding[8];
    uint32_t non_secure_payload_length;
    uint32_t non_secure_payload_hash;
} __attribute__((packed));

static_assert(sizeof(STM32BaseHeaderV2_2) == 128);
static_assert(offsetof(STM32BaseHeaderV2_2, non_secure_payload_length) == 120);

struct STM32AuthenticationExtensionV2Common {
    uint32_t extension_type;
    uint32_t extension_length;
    uint32_t public_key_index;
    uint32_t public_key_count;
    uint32_t ecdsa_algorithm;
    unsigned char ecdsa_public_key[OpenSslKeys::PUBLIC_KEY_SIZE];
    unsigned char public_key_hashes[OpenSslKeys::PUBLIC_KEY_COUNT][SHA256_DIGEST_LENGTH];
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

static_assert(sizeof(STM32AuthenticationExtensionV2Common) == 340);
static_assert(sizeof(STM32DecryptionExtensionV2Common) == 32);
static_assert(sizeof(STM32PaddingExtensionHeaderV2Common) == 8);
