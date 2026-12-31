#pragma once

#include "yara/yara_wrapper.h"

namespace yara {

// The upstream scan_bytes overload cannot supply the ManaPE module data.
Y_DECLSPEC const_matches scan_pe_bytes(const std::string& path, const std::vector<std::uint8_t>& bytes,
                                       pmanape_data module);

} // namespace yara
