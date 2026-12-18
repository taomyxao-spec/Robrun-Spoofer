// verify_identity.cpp — standalone coherence + cross-path verifier
//
// Runs the same audit the spoofer runs after applying a profile, without the
// GUI. Useful before a session, and as the pass/fail gate after a spoof.
//
//   VerifyIdentity.exe          audit + cross-path verification
//   VerifyIdentity.exe audit    coherence audit only
//   VerifyIdentity.exe verify   cross-path verification only
//   VerifyIdentity.exe ram      RAM module table + mirror comparison
//
// Exit code 0 = every applicable check passed, 1 = something disagrees.
#include <Windows.h>
#include <cstdio>
#include <string>
#include <vector>

#include "identity_coherence.hpp"
#include "spoof_verify.hpp"

static void print_header(const char* title)
{
    printf("\n== %s ==\n", title);
}

static int run_audit()
{
    print_header("coherence audit");
    auto lines = aegis::coherence::audit_live();
    bool anyFail = false;
    for (const auto& l : lines)
    {
        const char* tag = l.verdict == "PASS" ? "PASS"
                        : l.verdict == "WARN" ? "WARN"
                        : l.verdict == "FAIL" ? "FAIL" : "N/A ";
        printf("[%-4s] %-34s %s", tag, l.name.c_str(), l.value.c_str());
        if (!l.note.empty()) printf("   <%s>", l.note.c_str());
        printf("\n");
        if (l.verdict == "FAIL") anyFail = true;
    }
    printf("\n%d pass, %d warn, %d fail\n",
           aegis::coherence::count(lines, "PASS"),
           aegis::coherence::count(lines, "WARN"),
           aegis::coherence::count(lines, "FAIL"));
    return anyFail ? 1 : 0;
}

static int run_verify()
{
    print_header("cross-path verification");
    auto checks = aegis::verify::run_all();
    bool ok = true;
    for (const auto& c : checks)
    {
        const char* tag = !c.applicable ? "N/A " : (c.ok ? "PASS" : "FAIL");
        printf("[%-4s] %-38s %s\n", tag, c.name.c_str(), c.detail.c_str());
        if (c.applicable && !c.ok) ok = false;
    }
    printf("\n%s\n", ok ? "all applicable paths agree" : "disagreement detected");
    return ok ? 0 : 1;
}

static int run_ram()
{
    print_header("RAM (SMBIOS Type 17)");
    std::vector<uint8_t> live;
    if (!aegis::ram::read_live(live))
    {
        printf("live RSMB table unavailable\n");
        return 1;
    }
    auto mods = aegis::ram::parse(live);
    if (mods.empty())
    {
        printf("no Type 17 structures in the table\n");
        return 1;
    }
    for (const auto& m : mods)
    {
        printf("module %d  %s / %s\n", m.index, m.locator.c_str(), m.bank.c_str());
        printf("         mfg    %s\n", m.manufacturer.c_str());
        printf("         part   %s\n", m.part.c_str());
        printf("         serial %s\n", m.serial.c_str());
        printf("         %u MB @ %u MT/s\n", m.size_mb, (unsigned)m.speed);
    }
    printf("\n-- firmware vs WMI mirror --\n");
    for (const auto& l : aegis::ram::audit()) printf("  %s\n", l.c_str());
    return 0;
}

int main(int argc, char** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    std::string mode = argc > 1 ? argv[1] : "all";

    if (mode == "audit")  return run_audit();
    if (mode == "verify") return run_verify();
    if (mode == "ram")    return run_ram();

    int a = run_ram();
    int b = run_audit();
    int c = run_verify();
    return (a || b || c) ? 1 : 0;
}
