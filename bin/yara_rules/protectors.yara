import "manape"

// Keep these signatures separate from the generated PEiD database.
// Oreans loader variants documented by Detect It Easy:
// https://github.com/horsicq/Detect-It-Easy/blob/master/db/PE/protector_Themida.2.sg
// The shared loader identifies a family, not a particular license product.
rule Oreans_Themida_WinLicense_2
{
    meta:
        packer_name = "Oreans Themida / WinLicense 2.x"
    strings:
        $x86 = { 83 EC 04 50 53 E8 01 00 00 00 CC 58 89 C3 40
                 2D [4] 2D [4] 05 [4] 80 3B CC 75 ?? C6 03 00 }
        $x86_early = { 83 EC 04 50 53 E8 01 00 00 00 CC 58 8B D8 40 }
        $x64 = { 48 83 EC 08 50 53 E8 01 00 00 00 CC 58 48 89 C3 48 FF C0
                 48 2D [4] 48 2D [4] 48 05 [4] 80 3B CC 75 ?? C6 03 00 }
    condition:
        $x86 at manape.ep or $x86_early at manape.ep or $x64 at manape.ep
}

// 3.x section markers: https://github.com/ergrelet/unlicense/blob/main/unlicense/version_detection.py
// Space-filled names: https://mandiant.github.io/capa/rules/packed%20with%20Themida/
// Require independent layout evidence. The section table starts after the
// PE signature, COFF header and variable-sized optional header.
rule Oreans_Themida_WinLicense_3
{
    meta:
        packer_name = "Oreans Themida / WinLicense 3.x"
    strings:
        $themida = ".themida"
        $winlice = ".winlice"
        $boot = ".boot\x00\x00\x00"
    condition:
        not Oreans_Themida_WinLicense_2 and ($themida or $winlice) and
        manape.num_sections >= 2 and
        for any table in (uint32(0x3c) + 24 + uint16(uint32(0x3c) + 20)) : (
            for any i in (0 .. manape.num_sections - 1) : (
                $themida at (table + 40*i) or $winlice at (table + 40*i)
            ) and (
                for any j in (0 .. manape.num_sections - 1) : (
                    $boot at (table + 40*j) and manape.ep != 0xffffffff and
                    manape.ep >= manape.sections[j].start and manape.ep < manape.sections[j].end
                ) or
                for 2 k in (0 .. manape.num_sections - 1) : (
                    uint32(table + 40*k) == 0x20202020 and uint32(table + 40*k + 4) == 0x20202020
                )
            )
        )
}
