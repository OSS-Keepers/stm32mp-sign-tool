// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "stm32-image-format.hpp"
#include "stm32-header-v2-layout.hpp"

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <vector>

class Logger;

template <typename BaseHeader>
class STM32ImageFormatV2Common final : public STM32ImageFormat {
public:
    static constexpr std::size_t PUBLIC_KEY_COUNT = OpenSslKeys::PUBLIC_KEY_COUNT;
    static constexpr std::size_t HEADER_SIZE = 512;
    static constexpr std::size_t SIGNATURE_SIZE = 64;

    STM32ImageFormatV2Common(std::shared_ptr<OpenSslKeys> openSslKeys,
                            std::shared_ptr<Logger> logger,
                            std::vector<std::string> publicKeyDescriptors = {},
                            int publicKeyIndex = -1);

    int verify(const std::vector<unsigned char>& image) override;
    int sign(std::vector<unsigned char>& image, const std::string& keyDesc,
             const std::optional<std::string>& passphrase) override;

private:
    struct Header {
        BaseHeader base_header;
        std::optional<STM32AuthenticationExtensionV2Common> authentication_extension;
        std::optional<STM32DecryptionExtensionV2Common> decryption_extension;
        STM32PaddingExtensionV2Common padding_extension;
    };

    Header unpackHeader(const std::vector<unsigned char>& image);
    void repackHeader(std::vector<unsigned char>& image, const Header& header);
    int prepareAuthenticationExtension(Header& header);
    static std::vector<unsigned char> getSignedData(
        const std::vector<unsigned char>& image, size_t hashEnd);

    std::shared_ptr<OpenSslKeys> openSslKeys;
    std::shared_ptr<Logger> logger;
    std::vector<std::string> publicKeyDescriptors;
    int publicKeyIndex;
};
