# dkim-key-check

Read a DKIM key record and see whether it is still fit to use.

The DKIM public key lives in DNS as a TXT record at `selector._domainkey.yourdomain`, and nothing about it expires. A 1024-bit key set up years ago keeps signing, keeps passing, and stays the weakest thing in the chain. This reads the record, pulls the real key size out of the DER structure, and reports the flags that change how receivers treat your signatures.

## What it checks

**Key record** (`v=DKIM1; k=rsa; p=...`)

| Check | Severity |
| --- | --- |
| `v=DKIM1` present and correct | error / note |
| `k=` is `rsa` or `ed25519` | warning |
| `p=` present, valid base64, decodes to a real DER public key | error |
| RSA key below 1024 bits | error |
| RSA key of 1024 bits (works, but past its life) | warning |
| Ed25519 key that is not 32 bytes | error |
| `t=y` testing flag, which tells receivers to ignore failures | warning |
| `h=` allowing SHA-1 | warning |
| `p=` empty (a revoked key) | note |
| `t=s`, `g=`, `n=`, unknown tags, duplicate tags, malformed chunks | note / warning / error |

**Signature header** (`v=1; a=rsa-sha256; d=...; s=...`)

| Check | Severity |
| --- | --- |
| `a=` uses SHA-1 | warning |
| missing `a=`, `d=`, `s=`, `h=`, `bh=` or `b=` | error |
| no `t=` timestamp | note |

The key size comes from the DER itself, not from the length of the base64, so a padded or truncated key cannot fool it.

## Requirements

Python 3.8 or newer. Standard library only. No DNS lookups, no network calls.

## Usage

```bash
python3 dkimcheck.py record "v=DKIM1; k=rsa; p=MIIBIjANBg..."
python3 dkimcheck.py signature "v=1; a=rsa-sha256; d=example.com; s=selector1; h=from:to; bh=...; b=..."
python3 dkimcheck.py file sample-records.txt
python3 dkimcheck.py record "v=DKIM1; k=rsa; p=..." --json
```

Get the record first, then paste it:

```bash
dig +short TXT selector1._domainkey.example.com
```

Exit codes: 0 when there are no errors, 1 when at least one error was found (so a weak key or a broken record can fail a check), 2 for a usage problem or an unreadable file. Warnings and notes do not change the exit code.

Example run against the bundled `sample-records.txt`:

```
$ python3 dkimcheck.py file sample-records.txt
DKIM key record: k=rsa, 2048-bit key
  0 error(s), 0 warning(s)

DKIM key record: k=rsa, 1024-bit key
  WARNING dkim.key-small                 1024-bit RSA key. It still works, but 1024-bit keys are at the end of their life and many receivers weigh them lower. Rotate to 2048.
  0 error(s), 1 warning(s)

DKIM key record: k=ed25519, 256-bit key
  0 error(s), 0 warning(s)

DKIM key record: k=rsa, 1024-bit key
  WARNING dkim.key-small                 1024-bit RSA key. It still works, but 1024-bit keys are at the end of their life and many receivers weigh them lower. Rotate to 2048.
  WARNING dkim.testing-mode              t=y marks the domain as testing. Receivers are told not to treat a DKIM failure as a failure, so a broken key goes unnoticed.
  WARNING dkim.sha1-allowed              h= allows sha1, which is deprecated for DKIM. List sha256 only.
  0 error(s), 3 warning(s)

DKIM key record: k=rsa
  NOTE    dkim.key-revoked               p= is empty, which is how a key is revoked. Mail signed with this selector will fail DKIM, which is the intent.
  0 error(s), 0 warning(s)

DKIM signature: a=rsa-sha256 d=example.com s=selector1
  0 error(s), 0 warning(s)

DKIM signature: a=rsa-sha1 d=example.com s=old-selector
  WARNING dkim.signature-sha1            a=rsa-sha1 uses SHA-1, which is deprecated for DKIM. Sign with rsa-sha256 or ed25519-sha256.
  NOTE    dkim.signature-no-timestamp    No t= timestamp; receivers cannot tell how old the signature is.
  0 error(s), 1 warning(s)
```

## What it does not do

- **It does not verify a signature.** It reads the key and the header. Proving a message really was signed needs the private key's domain to publish this key, the full message, and a verifier. Nothing here does cryptography.
- **It does not fetch the record from DNS.** You paste what `dig` returned, so it cannot tell you whether the selector you checked is the one your mail is actually signed with. Match the `s=` in a real signature header against the selector you look up.
- **It does not check whether the key is used, rotated or shared.** A perfect 2048-bit key that has been in place for six years passes every check here and may still deserve rotation.
- **It does not know your receiving setup.** Some receivers treat 1024-bit keys as failures, some do not; the warning says the key is old, not that it is currently failing.
- **It does not validate the rest of your email authentication.** For the SPF and DMARC records there is [dmarc-spf-lint](https://github.com/cloudshift360-eg/dmarc-spf-lint).

## Tests

```bash
python3 -m unittest test_dkimcheck
```

28 unit tests, standard library only. The RSA and Ed25519 public keys in the tests and in `sample-records.txt` are throwaway keys generated with openssl for this repo; no private key is included and none of them ever signed anything. Run on Python 3.10.12: 28 tests, all passing, including real DER parsing of 512, 1024 and 2048-bit RSA keys and a real Ed25519 key, which is how the key-size detection was verified rather than assumed.

---

Written while doing DMARC and email-security work: https://www.fiverr.com/cloudshift360
