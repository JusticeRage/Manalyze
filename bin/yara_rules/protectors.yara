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
