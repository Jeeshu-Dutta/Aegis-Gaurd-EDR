rule Suspicious_Test_String
{
    meta:
        description = "Detects test malware string"
        author = "XeNOR"
        date = "2026-02-15"

    strings:
        $malware_string = "malware_test_string"

    condition:
        $malware_string
}