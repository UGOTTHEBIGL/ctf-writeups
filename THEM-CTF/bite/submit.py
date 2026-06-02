#!/usr/bin/env python3
"""
Submit verified answers to the CTF service and print whatever question
comes next.

Usage:
    python3 submit.py
"""
import socket, re, time, random, sys

HOST = "45.130.164.173"
PORT = 30001

# (substring of question, answer) — order matters, more specific first
ANSWERS = [
    ("registry key path where machineguid",        r"HKLM\SOFTWARE\Microsoft\Cryptography"),
    ("malware download url",                       "https://mega.nz/folder/N3lBVQQT#AeiSi9X_pkYU29Xxz4tAzg"),
    ("phishing email received",                    "2026-05-25 07:15:00"),
    ("sender's email address",                     "support@gamemaster.pro"),
    ("subject line",                               "Your FREE Aimbot License Key Inside!"),
    ("email client",                               "Thunderbird"),
    ("filename of the malware",                    "bite.exe"),
    ("malware downloaded in edge",                 "2026-05-29 12:40:05"),
    ("absolute path the browser saved",            r"C:\Users\felisa\Downloads\bite.zip"),
    ("username of the victim",                     "felisa"),
    ("machineguid of the infected",                "2ec8f83b-8ec8-453b-8c2f-5a6a1773fe8b"),
    ("sha-256 hash of the dropper",                "fba69a6f8d51e9cf32db3b8f5dc7750c80745b0865e4d22dcd0cb8223a98b6ab"),
    ("sha-256 hash of the recovered ransomware",   "05bea37c91062cefcd3f845b54d971090cf3eb89ce6a9e07cb5095a9e4700220"),
    ("windows api does the dropper use to locate", "FindResourceA"),
    ("resource id does the dropper use",           "100"),
    ("resource type is the payload stored as",     "RCDATA"),
    ("rc4 decryption key embedded",                "e456bac6661a5c29"),
    ("dropper write the payload as in %temp%",     "svchost.exe"),
    ("programming language is the ransomware",     "Go"),
    ("hardcoded password extracted from the ransomware",
                                                   "thisissafepasswordbronocapongod"),
    ("hashing algorithm is used for key derivation",
                                                   "sha256"),
    ("aes-128-cbc encryption key",                 "a2801dc6ee7154284c308f52f8cadb7e"),
    ("aes-128-cbc initialization vector",          "bc10b391f3054bb1481bd9647bf4b453"),
    ("encryption algorithm and mode",              "AES-128-CBC"),
    ("padding scheme",                             "PKCS7"),
    ("filename extension is appended",             ".snake"),
    ("sha-256 hash of the prefetch file",          "95871f0fe8437b2d229ea960edd9581973af2c5b635555288c5774c6597c04b2"),
    ("hash of the prefetch",                       "95871f0fe8437b2d229ea960edd9581973af2c5b635555288c5774c6597c04b2"),
    ("how many times was bite.exe executed",       "1"),
    ("times was bite.exe executed",                "1"),
    ("bite.exe last execute",                      "2026-05-29 12:41:27"),
    ("did bite.exe last",                          "2026-05-29 12:41:27"),
    ("bite.exe execution time",                    "2026-05-29 12:41:27"),
    ("bite.exe ran",                               "2026-05-29 12:41:27"),
    ("full path of bite.exe",                      r"C:\Users\felisa\Downloads\bite\bite.exe"),
    ("path of bite.exe on disk",                   r"C:\Users\felisa\Downloads\bite\bite.exe"),
    ("path where the dropper was executed",        r"C:\Users\felisa\Downloads\bite\bite.exe"),
    ("path where svchost.exe was dropped",         r"C:\Users\felisa\AppData\Local\Temp\svchost.exe"),
    ("dropped svchost",                            r"C:\Users\felisa\AppData\Local\Temp\svchost.exe"),
    ("volume serial number",                       "F412-0DF3"),
    ("volume label",                               "NONAME"),
    ("filesystem",                                 "NTFS"),
    ("cluster size",                               "4096"),
    ("partition size",                             "24574"),
    ("number of last run times",                   "1"),
    ("user sid",                                   "S-1-5-21-1572913199-1981176707-3536504878-1000"),
    ("victim sid",                                 "S-1-5-21-1572913199-1981176707-3536504878-1000"),
    ("encrypted file names",                       "Notes.txt, Passwords.txt, Project Alpha.docx, screenshot.png"),
    ("original filenames",                         "Notes.txt, Passwords.txt, Project Alpha.docx, screenshot.png"),
    ("how many files",                             "4"),
    ("how many files were encrypted",              "4"),
    ("notes.txt was encrypted",                    "2026-05-29 12:41:28"),
    ("notes.txt encryption time",                  "2026-05-29 12:41:28"),
    ("encryption time",                            "2026-05-29 12:41:28"),
    ("when was the encryption",                    "2026-05-29 12:41:28"),
    ("sha-256 hash of the dropped",                "05bea37c91062cefcd3f845b54d971090cf3eb89ce6a9e07cb5095a9e4700220"),
    ("sha-256 of the dropped svchost",             "05bea37c91062cefcd3f845b54d971090cf3eb89ce6a9e07cb5095a9e4700220"),
    ("svchost.exe sha-256",                        "05bea37c91062cefcd3f845b54d971090cf3eb89ce6a9e07cb5095a9e4700220"),
    ("notes.txt size",                             "624"),
    ("name of the scheduled task",                 "Bite"),
    ("scheduled task name",                        "Bite"),
    ("ransom note filename",                       "README_DECRYPT.txt"),
    ("ransom note file",                           "README_DECRYPT.txt"),
    ("filename of the ransom note",                "README_DECRYPT.txt"),
    ("ransom amount",                              "0.05 BTC"),
    ("how much btc",                               "0.05"),
    ("bitcoin address",                            "bc1qsnek55m3l0v3r1337deadbeef00000000000"),
    ("btc address",                                "bc1qsnek55m3l0v3r1337deadbeef00000000000"),
    ("bitcoin wallet",                             "bc1qsnek55m3l0v3r1337deadbeef00000000000"),
    ("attacker's email",                           "pay@attacker.fake"),
    ("attacker email",                             "pay@attacker.fake"),
    ("contact email",                              "pay@attacker.fake"),
    ("how many files were encrypted",              "4"),
    ("number of encrypted files",                  "4"),
    ("c2 server",                                  "192.168.18.2"),
    ("staging server",                             "192.168.18.2"),
    ("attacker server",                            "192.168.18.2"),
    ("pop3 port",                                  "1110"),
    ("author, date, and version",                  "Felisa_2026-05-28_6.7"),
    ("author_date_version",                        "Felisa_2026-05-28_6.7"),
    ("filename of the encrypted file",             "Project Alpha.docx.snake"),
    ("port did thunderbird",                       "1110"),
    ("port",                                       "1337"),
    ("persistence mechanism",                      "Scheduled Task"),
    ("persistence",                                "Scheduled Task"),
    ("language of the dropper",                    "C"),
    ("dropper compiled",                           "GCC"),
]


def answer_for(question_text: str):
    q = question_text.lower()
    for needle, ans in ANSWERS:
        if needle in q:
            return ans
    return None


def main():
    s = socket.socket()
    s.settimeout(15)        # generous connect timeout; inner recv uses short reads
    s.connect((HOST, PORT))
    s.settimeout(1.5)       # short per-recv timeout so we react fast to the A##: prompt

    buf = ""
    transcript = ""
    answered = set()
    next_q = None

    # Match prompt-end like "A12: " (server is waiting for input)
    prompt_re = re.compile(r"A(\d+):\s*$")
    q_re = re.compile(r"Q(\d+):\s*(.+)")

    while True:
        try:
            chunk = s.recv(4096).decode("utf-8", "replace")
        except socket.timeout:
            chunk = None

        if chunk == "":
            break

        if chunk:
            buf += chunk
            transcript += chunk
            if re.search(r"flag\{|FLAG\{", buf):
                break
            # if we now see "A##: " at the end, the server is ready — respond now
            if not prompt_re.search(buf):
                continue

        # ready (either prompt-end seen or read timeout) — find latest Q
        matches = list(q_re.finditer(buf))
        if not matches:
            break

        idx, qtext = matches[-1].group(1), matches[-1].group(2).strip()
        if idx in answered:
            break

        ans = answer_for(qtext)
        if ans is None:
            # If stdin is interactive, ask for the answer instead of disconnecting.
            # Type just enter (blank line) to give up and end the session.
            if sys.stdin.isatty():
                print(f"\n>>> Q{idx}: {qtext}")
                print(">>> Enter answer (or blank line to stop):")
                try:
                    typed = input("    A> ").strip()
                except (EOFError, KeyboardInterrupt):
                    typed = ""
                if not typed:
                    next_q = f"Q{idx}: {qtext}"
                    break
                ans = typed
            else:
                next_q = f"Q{idx}: {qtext}"
                break

        s.sendall((ans + "\n").encode())
        answered.add(idx)
        buf = ""
        time.sleep(random.uniform(6.0, 10.0))

    s.close()

    print("=" * 60)
    print("TRANSCRIPT (last ~1200 chars)")
    print("=" * 60)
    print(transcript[-1200:])
    print()
    if next_q:
        print(f">>> Need a new answer for: {next_q}")


if __name__ == "__main__":
    main()
