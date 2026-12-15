// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "stm32-image-format-v2-common.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

class Logger;

class STM32ImageFormatV2_2 : public STM32ImageFormatV2Common {
public:
    STM32ImageFormatV2_2(std::shared_ptr<OpenSslKeys> openSslKeys,
                         std::shared_ptr<Logger> logger,
                         std::vector<std::string> publicKeyDescriptors = {},
                         int publicKeyIndex = -1);

    int verify(const std::vector<unsigned char>& image) override;
    int sign(std::vector<unsigned char>& image,
             const std::string& keyDesc,
             const std::optional<std::string>& passphrase) override;

private:
    // Layout:
    // [128-byte base header]
    // [optional authentication extension]
    // [optional decryption extension]
    // [padding extension to complete the 512-byte header]
    // [image payload]
    struct STM32BaseHeaderV2_2 {
        char magic[4];
        unsigned char signature[SIGNATURE_SIZE];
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

    using STM32HeaderV2_2 = STM32HeaderV2Common<STM32BaseHeaderV2_2>;

    STM32HeaderV2_2 unpackHeader(const std::vector<unsigned char>& image);
    void repackHeader(std::vector<unsigned char>& image, const STM32HeaderV2_2& header);
    int prepareAuthenticationExtension(STM32HeaderV2_2& header);
    static std::vector<unsigned char> getSignedData(
        const std::vector<unsigned char>& image, size_t hashEnd);

    std::shared_ptr<OpenSslKeys> openSslKeys;
    std::shared_ptr<Logger> logger;
    std::vector<std::string> publicKeyDescriptors;
    int publicKeyIndex;
};
