// disk_serial.hpp — vendor-format serial enforcement
//
// The generator and the validator must agree. When they don't, a correct spoof
// is reported as a failure and the operator is told to repair a value that is
// already fine - which is exactly what "Samsung drive serial does not start with
// S" was. This header is the single place that decides what a vendor's serial
// must look like, and it is pure so it can be tested against the validator.
#pragma once

#include <string>

namespace aegis::disk_serial
{
    // Forces the vendor prefix the verifier enforces. Returns the input unchanged
    // when the model is not recognised, so an unknown drive keeps its own format.
    inline std::string EnforceVendor(const std::string& model, std::string serial)
    {
        if (serial.empty())
            return serial;

        // Case-fold here rather than trusting the caller: a mixed-case model
        // string silently disabled every rule below, which is how a Samsung
        // drive kept a non-Samsung serial.
        std::string upper = model;
        for (char& c : upper)
            if (c >= 'a' && c <= 'z')
                c = static_cast<char>(c - 'a' + 'A');

        const bool samsung  = upper.find("SAMSUNG") != std::string::npos;
        const bool wd       = upper.find("WD") != std::string::npos ||
                              upper.find("WESTERN") != std::string::npos;
        const bool kingston = upper.find("KINGSTON") != std::string::npos;
        const bool seagate  = upper.find("SEAGATE") != std::string::npos;

        if (samsung && serial[0] != 'S')
            serial[0] = 'S';

        if (wd && serial.rfind("WD-", 0) != 0 && serial.rfind("E823", 0) != 0)
            serial = "WD-WMC" + serial;

        if (kingston && serial.rfind("50026B", 0) != 0)
            serial = "50026B" + serial;

        if (seagate && serial[0] != 'Z' && serial[0] != 'W' &&
            serial[0] != 'S' && serial.rfind("ST", 0) != 0)
            serial[0] = 'Z';

        return serial;
    }
}
