import base64
import hashlib
import hmac

from authz.ext.authn import _flip_sig


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def test_flipped_signature_always_decodes_to_different_bytes():
    # HS256 signature: 32 bytes -> 43 base64url chars, the last carries 4 unused bits
    for i in range(300):
        sig = base64.urlsafe_b64encode(hmac.new(b"k", str(i).encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        assert _b64d(_flip_sig(sig)) != _b64d(sig)
