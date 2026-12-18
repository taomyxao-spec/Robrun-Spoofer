#include <cstdio>
#include <vector>

int main(int argc, char** argv)
{
    if (argc < 3) return 1;
    FILE* in = std::fopen(argv[1], "rb");
    if (!in) return 2;
    std::fseek(in, 0, SEEK_END);
    long sz = std::ftell(in);
    std::fseek(in, 0, SEEK_SET);
    std::vector<unsigned char> data(sz > 0 ? static_cast<size_t>(sz) : 0);
    if (sz > 0 && std::fread(data.data(), 1, data.size(), in) != data.size()) {
        std::fclose(in);
        return 3;
    }
    std::fclose(in);

    FILE* out = std::fopen(argv[2], "w");
    if (!out) return 4;
    std::fprintf(out, "#pragma once\n#include <cstddef>\nstatic const unsigned char g_driverSys[] = {\n");
    for (size_t i = 0; i < data.size(); ++i) {
        if ((i % 16) == 0) std::fprintf(out, "    ");
        std::fprintf(out, "0x%02X%s", data[i], (i + 1 < data.size()) ? ", " : "");
        if ((i % 16) == 15 || i + 1 == data.size()) std::fprintf(out, "\n");
    }
    std::fprintf(out, "};\nstatic const size_t g_driverSysSize = sizeof(g_driverSys);\n");
    std::fclose(out);
    return 0;
}
