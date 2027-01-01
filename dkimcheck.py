#!/usr/bin/env python3
"""dkimcheck - read a DKIM key record and say whether it is still fit to use.

The DKIM public key lives in DNS as a TXT record, and nothing about it expires:
a 1024-bit key set up years ago keeps signing mail, keeps passing, and keeps
being the weakest link. This reads the record and reports the key type, the real
key size, and the flags that change how receivers treat your signatures.

Usage:
    python3 dkimcheck.py record "v=DKIM1; k=rsa; p=MIIBIjANBg..."
    python3 dkimcheck.py file records.txt
    python3 dkimcheck.py signature "v=1; a=rsa-sha256; d=example.com; s=sel; h=from:to; bh=...; b=..."

Exit codes:
    0  no errors (warnings and notes may still be printed)
    1  at least one error (bad record, undecodable key, key too weak)
    2  usage problem or unreadable file

The key size is read from the DER structure itself, not guessed from the
length of the base64. No DNS, no network. Standard library only.
Tested on Python 3.10.
"""

import base64
import binascii
import json
import sys

ERROR = "error"
WARNING = "warning"
NOTE = "note"

KNOWN_TAGS = {"v", "k", "p", "t", "s", "h", "n", "g", "g="}


def finding(severity, code, message):
    return {"severity": severity, "code": code, "message": message}


def read_tlv(data, offset):
    """Read one ASN.1 tag-length-value. Returns (tag, body, next_offset)."""
    if offset >= len(data):
        raise ValueError("truncated ASN.1")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated ASN.1 length")
    length = data[offset]
    offset += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or offset + count > len(data):
            raise ValueError("bad ASN.1 length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    if offset + length > len(data):
        raise ValueError("ASN.1 value runs past the end")
    return tag, data[offset:offset + length], offset + length


def rsa_public_key(der):
    """Pull (modulus_bits, exponent) out of a DER SubjectPublicKeyInfo."""
    tag, body, _ = read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a DER SEQUENCE")
    tag, _algorithm, offset = read_tlv(body, 0)
    if tag != 0x30:
        raise ValueError("missing AlgorithmIdentifier")
    tag, bit_string, _ = read_tlv(body, offset)
    if tag != 0x03 or not bit_string:
        raise ValueError("missing BIT STRING")
    if bit_string[0] != 0:
        raise ValueError("unexpected unused bits in BIT STRING")
    tag, sequence, _ = read_tlv(bit_string, 1)
    if tag != 0x30:
        raise ValueError("not an RSAPublicKey")
    tag, modulus, offset = read_tlv(sequence, 0)
    if tag != 0x02:
        raise ValueError("missing modulus")
    tag, exponent, _ = read_tlv(sequence, offset)
    if tag != 0x02:
        raise ValueError("missing exponent")
    modulus_int = int.from_bytes(modulus, "big")
    exponent_int = int.from_bytes(exponent, "big")
    return modulus_int.bit_length(), exponent_int


def split_record(text):
    tags = {}
    order = []
    for chunk in text.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "=" not in chunk:
            tags.setdefault("_malformed", []).append(chunk)
            continue
        name, _, value = chunk.partition("=")
        name = name.strip().lower()
        if name in tags:
            tags.setdefault("_duplicates", []).append(name)
        tags[name] = value.strip()
        order.append(name)
    return tags, order


def check_key_record(text):
    findings = []
    tags, order = split_record(text)
    detail = {"kind": "key record", "key_type": None, "key_bits": None, "flags": sorted(tags)}

    for chunk in tags.get("_malformed", []):
        findings.append(finding(ERROR, "dkim.malformed-tag",
                                "'%s' is not a tag=value pair." % chunk))
    for name in tags.get("_duplicates", []):
        findings.append(finding(WARNING, "dkim.duplicate-tag",
                                "Tag '%s' appears more than once; receivers use the first." % name))

    version = tags.get("v")
    if version is None:
        findings.append(finding(NOTE, "dkim.no-version",
                                "No v= tag. DKIM1 is assumed, and it is clearer to say so."))
    elif version.upper() != "DKIM1":
        findings.append(finding(ERROR, "dkim.bad-version",
                                "v=%s is not a DKIM key record version; use v=DKIM1." % version))

    key_type = (tags.get("k") or "rsa").lower()
    detail["key_type"] = key_type
    if key_type not in ("rsa", "ed25519"):
        findings.append(finding(WARNING, "dkim.unknown-key-type",
                                "k=%s is not a key type this tool knows (rsa or ed25519)." % key_type))

    key = tags.get("p")
    if key is None:
        findings.append(finding(ERROR, "dkim.no-key",
                                "No p= tag, so there is no public key in this record."))
    elif key == "":
        findings.append(finding(NOTE, "dkim.key-revoked",
                                "p= is empty, which is how a key is revoked. Mail signed with this "
                                "selector will fail DKIM, which is the intent."))
    else:
        compact = "".join(key.split())
        try:
            raw = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            raw = None
            findings.append(finding(ERROR, "dkim.bad-base64",
                                    "p= is not valid base64, so no receiver can load this key."))
        if raw is not None:
            if key_type == "rsa":
                try:
                    bits, exponent = rsa_public_key(raw)
                except ValueError as exc:
                    findings.append(finding(ERROR, "dkim.bad-key-structure",
                                            "p= decodes but is not a DER RSA public key: %s." % exc))
                else:
                    detail["key_bits"] = bits
                    detail["exponent"] = exponent
                    if bits < 1024:
                        findings.append(finding(ERROR, "dkim.key-too-weak",
                                                "%d-bit RSA key. Below 1024 bits is not acceptable "
                                                "anywhere; rotate it now." % bits))
                    elif bits < 2048:
                        findings.append(finding(WARNING, "dkim.key-small",
                                                "%d-bit RSA key. It still works, but 1024-bit keys are "
                                                "at the end of their life and many receivers weigh them "
                                                "lower. Rotate to 2048." % bits))
                    elif bits not in (2048, 3072, 4096):
                        findings.append(finding(NOTE, "dkim.unusual-key-size",
                                                "%d-bit RSA key: unusual but valid." % bits))
                    if exponent and exponent < 65537:
                        findings.append(finding(WARNING, "dkim.small-exponent",
                                                "Public exponent %d is smaller than the usual 65537." % exponent))
            elif key_type == "ed25519":
                detail["key_bits"] = len(raw) * 8
                if len(raw) != 32:
                    findings.append(finding(ERROR, "dkim.bad-ed25519-key",
                                            "An Ed25519 public key is 32 bytes; this one is %d." % len(raw)))

    flags = (tags.get("t") or "").lower()
    for flag in [item.strip() for item in flags.split(":") if item.strip()]:
        if flag == "y":
            findings.append(finding(WARNING, "dkim.testing-mode",
                                    "t=y marks the domain as testing. Receivers are told not to treat "
                                    "a DKIM failure as a failure, so a broken key goes unnoticed."))
        elif flag == "s":
            findings.append(finding(NOTE, "dkim.strict",
                                    "t=s says this selector is used only for mail from the domain "
                                    "itself, not from subdomains."))
        else:
            findings.append(finding(NOTE, "dkim.unknown-flag", "t=%s is not a flag this tool knows." % flag))

    granularity = tags.get("g")
    if granularity and granularity != "*":
        findings.append(finding(NOTE, "dkim.granularity",
                                "g=%s limits which i= identities may use this key. Most receivers "
                                "ignore g= entirely, so do not rely on it." % granularity))

    hashes = tags.get("h")
    if hashes:
        algorithms = [item.strip().lower() for item in hashes.split(":") if item.strip()]
        if "sha1" in algorithms:
            findings.append(finding(WARNING, "dkim.sha1-allowed",
                                    "h= allows sha1, which is deprecated for DKIM. List sha256 only."))

    note_text = tags.get("n")
    if note_text:
        findings.append(finding(NOTE, "dkim.note",
                                "The record carries a note (n=), which some verifiers display."))

    for name in tags:
        if name.startswith("_"):
            continue
        if name not in KNOWN_TAGS:
            findings.append(finding(WARNING, "dkim.unknown-tag",
                                    "Tag '%s' is not a DKIM key record tag; check for a typo." % name))

    return {"detail": detail, "findings": findings}


def check_signature(text):
    findings = []
    tags, order = split_record(text)
    detail = {"kind": "signature", "algorithm": tags.get("a"), "domain": tags.get("d"),
              "selector": tags.get("s"), "flags": sorted(tags)}

    algorithm = (tags.get("a") or "").lower()
    if not algorithm:
        findings.append(finding(ERROR, "dkim.signature-no-algorithm", "The signature has no a= algorithm."))
    elif "sha1" in algorithm:
        findings.append(finding(WARNING, "dkim.signature-sha1",
                                "a=%s uses SHA-1, which is deprecated for DKIM. Sign with "
                                "rsa-sha256 or ed25519-sha256." % algorithm))
    for tag in ("d", "s", "b", "bh", "h"):
        if not tags.get(tag):
            findings.append(finding(ERROR, "dkim.signature-missing-" + tag,
                                    "The signature has no %s= tag, so it is not a valid signature." % tag))
    if not tags.get("t"):
        findings.append(finding(NOTE, "dkim.signature-no-timestamp",
                                "No t= timestamp; receivers cannot tell how old the signature is."))

    return {"detail": detail, "findings": findings}


def read_records_file(path):
    records = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            kind = "record"
            lowered = line.lower()
            if lowered.startswith("record "):
                line = line[7:].strip()
            elif lowered.startswith("signature "):
                kind, line = "signature", line[10:].strip()
            records.append((kind, line))
    return records


def format_text(kind, result):
    detail = result["detail"]
    lines = []
    if kind == "signature":
        lines.append("DKIM signature: a=%s d=%s s=%s" % (
            detail.get("algorithm") or "?", detail.get("domain") or "?", detail.get("selector") or "?"))
    else:
        size = detail.get("key_bits")
        lines.append("DKIM key record: k=%s%s" % (
            detail.get("key_type") or "rsa",
            (", %d-bit key" % size) if size else ""))
    for item in result["findings"]:
        lines.append("  %-7s %-30s %s" % (item["severity"].upper(), item["code"], item["message"]))
    errors = sum(1 for item in result["findings"] if item["severity"] == ERROR)
    warnings = sum(1 for item in result["findings"] if item["severity"] == WARNING)
    lines.append("  %d error(s), %d warning(s)" % (errors, warnings))
    return "\n".join(lines)


def main(argv):
    args = list(argv)
    as_json = False
    if "--json" in args:
        args.remove("--json")
        as_json = True

    if len(args) < 2:
        sys.stderr.write(__doc__)
        return 2

    mode = args[0].lower()
    results = []

    if mode == "record":
        results.append(("record", check_key_record(args[1])))
    elif mode == "signature":
        results.append(("signature", check_signature(args[1])))
    elif mode == "file":
        try:
            records = read_records_file(args[1])
        except OSError as exc:
            sys.stderr.write("cannot read %s: %s\n" % (args[1], exc))
            return 2
        if not records:
            sys.stderr.write("No records in %s\n" % args[1])
            return 2
        for kind, text in records:
            results.append((kind, check_key_record(text) if kind == "record" else check_signature(text)))
    else:
        sys.stderr.write("Unknown mode '%s'. Use record, signature or file.\n" % mode)
        return 2

    if as_json:
        payload = [{"kind": kind, "detail": result["detail"], "findings": result["findings"]}
                   for kind, result in results]
        print(json.dumps({"results": payload}, indent=2))
    else:
        for index, (kind, result) in enumerate(results):
            if index:
                print()
            print(format_text(kind, result))

    errors = sum(1 for _, result in results
                 for item in result["findings"] if item["severity"] == ERROR)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
