import hashlib
import os
import ssl
import unittest

import certifi


def _sha256_fingerprint(der: bytes) -> str:
    return ":".join("%02x" % byte for byte in hashlib.sha256(der).digest())


def _trusted_root_fingerprints() -> set:
    # Load the bundle exactly as a TLS client (e.g. requests/urllib3) does and
    # collect the SHA256 fingerprints of every trust anchor OpenSSL accepted.
    context = ssl.create_default_context(cafile=certifi.where())
    return {
        _sha256_fingerprint(der)
        for der in context.get_ca_certs(binary_form=True)
    }


def _bundle_fingerprints() -> set:
    # Independently parse every PEM block shipped in the bundle, so a
    # distrusted root cannot linger even if OpenSSL were to skip it.
    end_marker = "-----END CERTIFICATE-----"
    fingerprints = set()
    for block in certifi.contents().split(end_marker)[:-1]:
        pem = block[block.index("-----BEGIN CERTIFICATE-----"):] + end_marker
        fingerprints.add(_sha256_fingerprint(ssl.PEM_cert_to_DER_cert(pem)))
    return fingerprints


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )


class TestDistrustedRoots(unittest.TestCase):
    """Roots that were distrusted must not be usable as trust anchors."""

    def assert_roots_not_trusted(self, removed: dict) -> None:
        content = certifi.contents()
        trusted = _trusted_root_fingerprints()
        bundled = _bundle_fingerprints()
        # Sanity check: the fingerprint helpers really see the bundle.
        assert len(trusted) > 100
        assert len(bundled) > 100
        for label, fingerprint in removed.items():
            assert fingerprint not in trusted, label
            assert fingerprint not in bundled, label
            assert '# Label: "%s"' % label not in content

    def test_cve_2023_37920_e_tugra_roots_not_trusted(self) -> None:
        self.assert_roots_not_trusted({
            "E-Tugra Certification Authority":
                "b0:bf:d5:2b:b0:d7:d9:bd:92:bf:5d:4d:c1:3d:a2:55"
                ":c0:2c:54:2f:37:83:65:ea:89:39:11:f5:5e:55:f2:3c",
            "E-Tugra Global Root CA RSA v3":
                "ef:66:b0:b1:0a:3c:db:9f:2e:36:48:c7:6b:d2:af:18"
                ":ea:d2:bf:e6:f1:17:65:5e:28:c4:06:0d:a1:a3:f4:c2",
            "E-Tugra Global Root CA ECC v3":
                "87:3f:46:85:fa:7f:56:36:25:25:2e:6d:36:bc:d7:f1"
                ":6f:c2:49:51:f2:64:e4:7e:1b:95:4f:49:08:cd:ca:13",
            "Hongkong Post Root CA 1":
                "f9:e6:7d:33:6c:51:00:2a:c0:54:c6:32:02:2d:66:dd"
                ":a2:e7:e3:ff:f1:0a:d0:61:ed:31:d8:bb:b4:10:cf:b2",
        })

    def test_cve_2024_39689_globaltrust_root_not_trusted(self) -> None:
        self.assert_roots_not_trusted({
            "GLOBALTRUST 2020":
                "9a:29:6a:51:82:d1:d4:51:a2:e3:7f:43:9b:74:da:af"
                ":a2:67:52:33:29:f9:0f:9a:0d:20:07:c3:34:e2:3c:9a",
        })

    def test_cve_2026_144304_emsign_ecc_g3_root_not_trusted(self) -> None:
        self.assert_roots_not_trusted({
            "emSign ECC Root CA - G3":
                "86:a1:ec:ba:08:9c:4a:8d:3b:be:27:34:c6:12:ba:34"
                ":1d:81:3e:04:3c:f9:e8:a8:62:cd:5c:57:a3:6b:be:6b",
        })

    def test_cve_2026_144304_remaining_emsign_roots_still_trusted(
        self,
    ) -> None:
        trusted = _trusted_root_fingerprints()
        for fingerprint in (
            # emSign Root CA - G1
            "40:f6:af:03:46:a9:9a:a1:cd:1d:55:5a:4e:9c:ce:62"
            ":c7:f9:63:46:03:ee:40:66:15:83:3d:c8:c8:d0:03:67",
            # emSign Root CA - C1
            "12:56:09:aa:30:1d:a0:a2:49:b9:7a:82:39:cb:6a:34"
            ":21:6f:44:dc:ac:9f:39:54:b1:42:92:f2:e8:c8:60:8f",
            # emSign ECC Root CA - C3
            "bc:4d:80:9b:15:18:9d:78:db:3e:1d:8c:f4:f9:72:6a"
            ":79:5d:a1:64:3c:a5:f1:35:8e:1d:db:0e:dc:0d:7e:b3",
        ):
            assert fingerprint in trusted
