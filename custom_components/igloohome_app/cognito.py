"""Async AWS Cognito authentication and session-signing client for igloohome."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import hmac
import json
import logging
import secrets
import time
from typing import Any
from urllib.parse import urlsplit

from aiohttp import ClientError, ClientSession, ClientTimeout

from .const import (
    COGNITO_CLIENT_IDS,
    COGNITO_ENDPOINT,
    COGNITO_MOBILE_CLIENT_ID,
    COGNITO_USER_POOL_ID,
    IGLOOHOME_SIG_VERSION,
    IGLOOHOME_USER_AGENT,
    TOKEN_EXPIRY_MARGIN_SECONDS,
)

_LOGGER = logging.getLogger(__name__)

# AWS Cognito 3072-bit SRP group parameters (RFC 5054)
_SRP_N_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
)
_SRP_N = int(_SRP_N_HEX, 16)
_SRP_G = 2
_INFO_BITS = b"Caldera Derived Key"

# ASN.1 DER constants for RSA-1024 X.509 SubjectPublicKeyInfo & PKCS#1 v1.5 SHA-512
_RSA_EXPONENT = 65537
_RSA_ALGORITHM_ID_DER = bytes.fromhex("300d06092a864886f70d0101010500")
_SHA512_DIGEST_INFO_PREFIX = bytes.fromhex("3051300d060960864801650304020305000440")
_SMALL_PRIMES = (
    3,
    5,
    7,
    11,
    13,
    17,
    19,
    23,
    29,
    31,
    37,
    41,
    43,
    47,
    53,
    59,
    61,
    67,
    71,
    73,
    79,
    83,
    89,
    97,
)
_MR_WITNESSES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)

_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)

_COGNITO_TIMEOUT = ClientTimeout(total=20)
MFA_CHALLENGES = frozenset({"SMS_MFA", "SOFTWARE_TOKEN_MFA", "EMAIL_OTP"})


class IgloohomeError(Exception):
    """Base error for igloohome integration."""


class IgloohomeConnectionError(IgloohomeError):
    """Raised when network communication with Cognito or igloohome cloud fails."""


class IgloohomeAuthError(IgloohomeError):
    """Raised when credentials or tokens are rejected."""


class IgloohomeUserNotFoundError(IgloohomeAuthError):
    """Raised when Cognito reports UserNotFoundException (e.g. pre-migration user)."""


class IgloohomeClientRejectedError(IgloohomeAuthError):
    """Raised when a specific Cognito App Client or PreAuth Lambda rejects the flow."""


@dataclass(slots=True)
class IgloohomeSigningKey:
    """Session keypair registered in Cognito ClientMetadata for IG-V2 request signing."""

    device_uuid: str
    modulus_hex: str
    private_exponent_hex: str
    public_key_pem: str


class IgloohomeMfaRequired(IgloohomeError):
    """Raised when AWS Cognito requires a second-factor verification code."""

    def __init__(
        self,
        challenge_name: str,
        session: str,
        challenge_parameters: dict[str, Any],
        client_id: str,
        signing_key: IgloohomeSigningKey | None = None,
    ) -> None:
        """Initialize MFA challenge exception."""
        super().__init__(f"MFA challenge required: {challenge_name}")
        self.challenge_name = challenge_name
        self.session = session
        self.challenge_parameters = challenge_parameters
        self.client_id = client_id
        self.signing_key = signing_key


def _is_probable_prime(candidate: int) -> bool:
    """Perform trial division and 12-round Miller-Rabin primality check."""
    if candidate < 2 or candidate % 2 == 0:
        return candidate == 2
    for sp in _SMALL_PRIMES:
        if candidate % sp == 0:
            return candidate == sp

    d_val = candidate - 1
    rounds = 0
    while d_val % 2 == 0:
        d_val //= 2
        rounds += 1

    for witness in _MR_WITNESSES:
        x_val = pow(witness, d_val, candidate)
        if x_val == 1 or x_val == candidate - 1:
            continue
        for _ in range(rounds - 1):
            x_val = pow(x_val, 2, candidate)
            if x_val == candidate - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    """Generate a random odd probable prime with the exact requested bit length."""
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(cand):
            return cand


def _der_encode_length(length: int) -> bytes:
    """Encode an ASN.1 DER length prefix."""
    if length < 0x80:
        return bytes([length])
    len_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(len_bytes)]) + len_bytes


def _der_encode_tlv(tag: int, content: bytes) -> bytes:
    """Encode an ASN.1 DER tag-length-value element."""
    return bytes([tag]) + _der_encode_length(len(content)) + content


def _der_encode_integer(value: int) -> bytes:
    """Encode a non-negative integer as ASN.1 DER INTEGER."""
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_encode_tlv(0x02, raw)


def generate_igloohome_signing_key(
    device_uuid: str | None = None,
) -> IgloohomeSigningKey:
    """Generate a 1024-bit RSA keypair and X.509 SPKI PEM matching the mobile app."""
    resolved_uuid = (device_uuid or "").strip() or f"ha-{secrets.token_hex(8)}"
    while True:
        p_prime = _generate_prime(512)
        q_prime = _generate_prime(512)
        modulus = p_prime * q_prime
        if p_prime != q_prime and modulus.bit_length() == 1024:
            phi = (p_prime - 1) * (q_prime - 1)
            if phi % _RSA_EXPONENT != 0:
                priv_exp = pow(_RSA_EXPONENT, -1, phi)
                break

    pkcs1_pub = _der_encode_tlv(
        0x30, _der_encode_integer(modulus) + _der_encode_integer(_RSA_EXPONENT)
    )
    spki_der = _der_encode_tlv(
        0x30, _RSA_ALGORITHM_ID_DER + _der_encode_tlv(0x03, b"\x00" + pkcs1_pub)
    )
    b64_spki = base64.b64encode(spki_der).decode("ascii")
    pem = f"-----BEGIN PUBLIC KEY-----\n{b64_spki}\n-----END PUBLIC KEY-----"

    return IgloohomeSigningKey(
        device_uuid=resolved_uuid,
        modulus_hex=format(modulus, "x"),
        private_exponent_hex=format(priv_exp, "x"),
        public_key_pem=pem,
    )


def sign_rsassa_pkcs1_v15_sha512(
    message: bytes,
    modulus_hex: str,
    private_exponent_hex: str,
) -> str:
    """Compute Base64(SHA512withRSA) signature using pure-Python PKCS#1 v1.5."""
    modulus = int(modulus_hex, 16)
    priv_exp = int(private_exponent_hex, 16)
    key_bytes = (modulus.bit_length() + 7) // 8
    digest_info = _SHA512_DIGEST_INFO_PREFIX + hashlib.sha512(message).digest()
    pad_len = key_bytes - 3 - len(digest_info)
    if pad_len < 8:
        raise IgloohomeAuthError("RSA signing key modulus is too short for SHA-512")

    encoded_msg = b"\x00\x01" + (b"\xff" * pad_len) + b"\x00" + digest_info
    sig_int = pow(int.from_bytes(encoded_msg, "big"), priv_exp, modulus)
    sig_bytes = sig_int.to_bytes(key_bytes, "big")
    return base64.b64encode(sig_bytes).decode("ascii")


def build_igloohome_signed_headers(
    *,
    method: str,
    url: str,
    body_text: str,
    bearer_token: str,
    device_uuid: str,
    modulus_hex: str,
    private_exponent_hex: str,
    user_agent: str = IGLOOHOME_USER_AGENT,
    timestamp: str | None = None,
) -> dict[str, str]:
    """Build authenticated + IG-V2 signed HTTP headers for api5.igloohome.co."""
    auth_header = f"Bearer {bearer_token}"
    headers: dict[str, str] = {
        "Authorization": auth_header,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": user_agent,
    }
    if not (device_uuid and modulus_hex and private_exponent_hex):
        return headers

    parsed = urlsplit(url)
    path = parsed.path or "/"
    query_str = parsed.query or ""
    ts_str = timestamp or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    body_hash = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
    canonical_headers = f"authorization:{auth_header}\nhost:\nuser-agent:{user_agent}\n"
    canonical_request = "\n".join(
        [
            method.upper(),
            path,
            query_str,
            canonical_headers,
            "authorization;host;user-agent",
            body_hash,
        ]
    )
    canonical_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = "\n".join([IGLOOHOME_SIG_VERSION, ts_str, canonical_hash])
    signature_b64 = sign_rsassa_pkcs1_v15_sha512(
        string_to_sign.encode("utf-8"),
        modulus_hex=modulus_hex,
        private_exponent_hex=private_exponent_hex,
    )

    headers["x-ig-sig-version"] = IGLOOHOME_SIG_VERSION
    headers["x-ig-ts"] = ts_str
    headers["x-ig-signature-key-id"] = device_uuid
    headers["x-ig-signature"] = signature_b64
    return headers


def decode_jwt_payload(token: str) -> dict[str, Any]:
    """Decode a JWT payload dictionary without requiring external libraries."""
    if not token or "." not in token:
        return {}
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    payload_b64 = parts[1]
    padding = "=" * ((4 - len(payload_b64) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload_b64 + padding)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (ValueError, UnicodeDecodeError):
        return {}


def _int_to_cognito_bytes(value: int) -> bytes:
    """Convert non-negative int to signed two's-complement big-endian bytes (Java BigInteger)."""
    if value == 0:
        return b"\x00"
    hex_str = format(value, "x")
    if len(hex_str) % 2 == 1:
        hex_str = "0" + hex_str
    raw = bytes.fromhex(hex_str)
    if raw[0] >= 0x80:
        raw = b"\x00" + raw
    return raw


def _sha256(data: bytes) -> bytes:
    """Compute SHA-256 digest."""
    return hashlib.sha256(data).digest()


_SRP_K = int.from_bytes(
    _sha256(_int_to_cognito_bytes(_SRP_N) + _int_to_cognito_bytes(_SRP_G)),
    "big",
)


def format_cognito_timestamp(dt: datetime | None = None) -> str:
    """Format UTC timestamp in Cognito's exact 'EEE MMM d HH:mm:ss UTC yyyy' format."""
    now = (dt or datetime.now(UTC)).astimezone(UTC)
    weekday = _WEEKDAYS[now.weekday()]
    month = _MONTHS[now.month - 1]
    return f"{weekday} {month} {now.day} {now:%H:%M:%S} UTC {now.year}"


def _generate_srp_ephemeral() -> tuple[int, int]:
    """Generate ephemeral SRP6a (a, A) keypair off the event loop."""
    small_a = secrets.randbits(1024)
    large_a = pow(_SRP_G, small_a, _SRP_N)
    while large_a % _SRP_N == 0:
        small_a = secrets.randbits(1024)
        large_a = pow(_SRP_G, small_a, _SRP_N)
    return small_a, large_a


def compute_srp_claim_signature(
    *,
    pool_name: str,
    user_id_for_srp: str,
    password: str,
    salt_hex: str,
    srp_b_hex: str,
    secret_block_b64: str,
    small_a: int,
    large_a: int,
    timestamp: str,
) -> str:
    """Compute AWS Cognito PASSWORD_CLAIM_SIGNATURE for SRP6a."""
    large_b = int(srp_b_hex, 16)
    if large_b <= 0 or large_b % _SRP_N == 0:
        raise IgloohomeAuthError("Invalid SRP_B parameter received from Cognito")

    u_val = int.from_bytes(
        _sha256(_int_to_cognito_bytes(large_a) + _int_to_cognito_bytes(large_b)),
        "big",
    )
    if u_val == 0:
        raise IgloohomeAuthError("Invalid SRP u parameter derived during handshake")

    user_pass_hash = _sha256(f"{pool_name}{user_id_for_srp}:{password}".encode())
    salt_int = int(salt_hex, 16)
    x_val = int.from_bytes(
        _sha256(_int_to_cognito_bytes(salt_int) + user_pass_hash),
        "big",
    )

    g_mod_pow_xn = pow(_SRP_G, x_val, _SRP_N)
    int_val = (large_b - _SRP_K * g_mod_pow_xn) % _SRP_N
    s_val = pow(int_val, small_a + u_val * x_val, _SRP_N)

    # Cognito HKDF key derivation
    prk = hmac.new(
        _int_to_cognito_bytes(u_val),
        _int_to_cognito_bytes(s_val),
        hashlib.sha256,
    ).digest()
    hkdf_key = hmac.new(
        prk,
        _INFO_BITS + b"\x01",
        hashlib.sha256,
    ).digest()[:16]

    secret_block = base64.b64decode(secret_block_b64)
    msg = (
        pool_name.encode("utf-8")
        + user_id_for_srp.encode("utf-8")
        + secret_block
        + timestamp.encode("utf-8")
    )
    sig = hmac.new(hkdf_key, msg, hashlib.sha256).digest()
    return base64.b64encode(sig).decode("ascii")


def _build_mobile_client_metadata(
    username: str,
    signing_key: IgloohomeSigningKey | None,
) -> dict[str, str]:
    """Build Cognito ClientMetadata payload registering the session signing key."""
    if signing_key is None:
        return {"email": username}
    return {
        "uuid": signing_key.device_uuid,
        "osVersion": "14",
        "model": "HomeAssistant",
        "manufacturer": "HomeAssistant",
        "fcmToken": "",
        "fcmId": "",
        "publicKey": signing_key.public_key_pem,
        "language": "en",
        "email": username,
        "platform": "Android",
    }


@dataclass(slots=True)
class CognitoTokens:
    """Container for AWS Cognito session tokens and IG-V2 request signing keys."""

    access_token: str
    id_token: str
    refresh_token: str
    expires_at: float
    client_id: str
    user_sub: str = ""
    username: str = ""
    email: str = ""
    device_uuid: str = ""
    signing_key_n: str = ""
    signing_key_d: str = ""

    @property
    def has_signing_key(self) -> bool:
        """Return True if a mobile IG-V2 session signing keypair is attached."""
        return bool(self.device_uuid and self.signing_key_n and self.signing_key_d)

    def is_expired(self, margin_seconds: int = TOKEN_EXPIRY_MARGIN_SECONDS) -> bool:
        """Return True if the access token is expired or within safety margin."""
        return time.time() + margin_seconds >= self.expires_at

    @classmethod
    def from_auth_result(
        cls,
        auth_result: dict[str, Any],
        client_id: str,
        fallback_refresh_token: str = "",
        fallback_email: str = "",
        device_uuid: str = "",
        signing_key_n: str = "",
        signing_key_d: str = "",
    ) -> CognitoTokens:
        """Build CognitoTokens from Cognito's AuthenticationResult payload."""
        access_token = auth_result.get("AccessToken", "")
        id_token = auth_result.get("IdToken", "")
        refresh_token = auth_result.get("RefreshToken") or fallback_refresh_token
        if not access_token:
            raise IgloohomeAuthError("Cognito response did not contain an AccessToken")

        access_claims = decode_jwt_payload(access_token)
        id_claims = decode_jwt_payload(id_token)

        exp = access_claims.get("exp")
        if isinstance(exp, (int, float)) and exp > 0:
            expires_at = float(exp)
        else:
            expires_in = int(auth_result.get("ExpiresIn", 3600))
            expires_at = time.time() + expires_in

        user_sub = str(id_claims.get("sub") or access_claims.get("sub") or "")
        username = str(
            id_claims.get("cognito:username")
            or access_claims.get("username")
            or fallback_email
        )
        email = str(id_claims.get("email") or fallback_email)

        return cls(
            access_token=access_token,
            id_token=id_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
            client_id=client_id,
            user_sub=user_sub,
            username=username,
            email=email,
            device_uuid=device_uuid,
            signing_key_n=signing_key_n,
            signing_key_d=signing_key_d,
        )


class CognitoAuthClient:
    """Async client for authenticating against igloohome's AWS Cognito User Pool."""

    def __init__(
        self,
        session: ClientSession,
        *,
        user_pool_id: str = COGNITO_USER_POOL_ID,
        endpoint: str = COGNITO_ENDPOINT,
        client_ids: tuple[str, ...] = COGNITO_CLIENT_IDS,
    ) -> None:
        """Initialize the Cognito authentication client."""
        self._session = session
        self._user_pool_id = user_pool_id
        self._endpoint = endpoint
        self._client_ids = tuple(client_ids)

    @property
    def _pool_name(self) -> str:
        """Return the short pool identifier after the AWS region underscore."""
        return self._user_pool_id.split("_", 1)[1]

    async def _cognito_request(self, target: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Send an AWS Cognito JSON 1.1 RPC request."""
        headers = {
            "Content-Type": "application/x-amz-json-1.1",
            "X-Amz-Target": f"AWSCognitoIdentityProviderService.{target}",
        }
        try:
            async with self._session.post(
                self._endpoint,
                headers=headers,
                data=json.dumps(payload),
                timeout=_COGNITO_TIMEOUT,
            ) as resp:
                raw_text = await resp.text()
                try:
                    data = json.loads(raw_text) if raw_text else {}
                except ValueError as err:
                    raise IgloohomeConnectionError(
                        f"Invalid JSON from Cognito (HTTP {resp.status})"
                    ) from err

                if resp.status >= 400:
                    err_type = str(data.get("__type", "")).split("#")[-1]
                    message = str(data.get("message") or data.get("Message") or err_type)
                    _LOGGER.warning(
                        "Cognito %s failed with %s: %s",
                        target,
                        err_type or resp.status,
                        message,
                    )
                    if err_type == "UserNotFoundException":
                        raise IgloohomeUserNotFoundError(message)
                    if err_type in {
                        "UserLambdaValidationException",
                        "ResourceNotFoundException",
                    }:
                        raise IgloohomeClientRejectedError(f"{err_type}: {message}")
                    if err_type in {
                        "NotAuthorizedException",
                        "UserNotConfirmedException",
                        "PasswordResetRequiredException",
                        "CodeMismatchException",
                        "ExpiredCodeException",
                    }:
                        raise IgloohomeAuthError(f"{err_type}: {message}")
                    if err_type == "InvalidParameterException":
                        raise ValueError(message)
                    raise IgloohomeConnectionError(
                        f"Cognito error ({err_type or resp.status}): {message}"
                    )
                return data
        except (ClientError, TimeoutError) as err:
            raise IgloohomeConnectionError(
                f"Unable to reach AWS Cognito endpoint: {err}"
            ) from err

    async def async_login(
        self,
        username: str,
        password: str,
        *,
        preferred_client_id: str | None = None,
        device_uuid: str | None = None,
    ) -> CognitoTokens:
        """Authenticate with igloohome credentials and register an IG-V2 session key."""
        clean_username = username.strip()
        candidates = (
            (preferred_client_id,)
            if preferred_client_id
            else self._client_ids
        )

        last_err: Exception | None = None
        for client_id in candidates:
            if not client_id:
                continue

            # Official mobile app client uses USER_PASSWORD_AUTH + RSA publicKey metadata
            if client_id == COGNITO_MOBILE_CLIENT_ID:
                signing_key = await asyncio.to_thread(
                    generate_igloohome_signing_key, device_uuid
                )
                try:
                    return await self._login_password(
                        clean_username,
                        password,
                        client_id,
                        signing_key=signing_key,
                    )
                except (
                    ValueError,
                    IgloohomeUserNotFoundError,
                    IgloohomeClientRejectedError,
                ) as pw_err:
                    last_err = pw_err
                    continue
                except IgloohomeMfaRequired:
                    raise
                except IgloohomeAuthError:
                    raise

            try:
                return await self._login_srp(clean_username, password, client_id)
            except (
                ValueError,
                IgloohomeUserNotFoundError,
                IgloohomeClientRejectedError,
            ) as srp_fallback_err:
                _LOGGER.debug(
                    "SRP flow fallback on client %s (%s); trying USER_PASSWORD_AUTH",
                    client_id,
                    srp_fallback_err,
                )
                try:
                    return await self._login_password(clean_username, password, client_id)
                except (
                    ValueError,
                    IgloohomeUserNotFoundError,
                    IgloohomeClientRejectedError,
                ) as pw_err:
                    last_err = pw_err
                    continue
            except IgloohomeMfaRequired:
                raise
            except IgloohomeAuthError:
                raise

        raise IgloohomeAuthError(
            f"Authentication failed across available client configurations: {last_err}"
        )

    async def _login_srp(
        self,
        username: str,
        password: str,
        client_id: str,
    ) -> CognitoTokens:
        """Perform 2-step USER_SRP_AUTH handshake against Cognito."""
        small_a, large_a = await asyncio.to_thread(_generate_srp_ephemeral)

        init_resp = await self._cognito_request(
            "InitiateAuth",
            {
                "AuthFlow": "USER_SRP_AUTH",
                "ClientId": client_id,
                "AuthParameters": {
                    "USERNAME": username,
                    "SRP_A": format(large_a, "x"),
                },
            },
        )

        if "AuthenticationResult" in init_resp:
            return CognitoTokens.from_auth_result(
                init_resp["AuthenticationResult"],
                client_id=client_id,
                fallback_email=username,
            )

        challenge_name = init_resp.get("ChallengeName", "")
        challenge_params = init_resp.get("ChallengeParameters") or {}
        if challenge_name != "PASSWORD_VERIFIER":
            if challenge_name in MFA_CHALLENGES:
                raise IgloohomeMfaRequired(
                    challenge_name=challenge_name,
                    session=init_resp.get("Session", ""),
                    challenge_parameters=challenge_params,
                    client_id=client_id,
                )
            raise IgloohomeAuthError(f"Unsupported Cognito challenge: {challenge_name}")

        user_id_for_srp = challenge_params.get("USER_ID_FOR_SRP") or username
        resolved_username = challenge_params.get("USERNAME") or user_id_for_srp
        salt_hex = challenge_params.get("SALT", "")
        srp_b_hex = challenge_params.get("SRP_B", "")
        secret_block_b64 = challenge_params.get("SECRET_BLOCK", "")
        timestamp = format_cognito_timestamp()

        claim_sig = await asyncio.to_thread(
            lambda: compute_srp_claim_signature(
                pool_name=self._pool_name,
                user_id_for_srp=user_id_for_srp,
                password=password,
                salt_hex=salt_hex,
                srp_b_hex=srp_b_hex,
                secret_block_b64=secret_block_b64,
                small_a=small_a,
                large_a=large_a,
                timestamp=timestamp,
            )
        )

        verify_resp = await self._cognito_request(
            "RespondToAuthChallenge",
            {
                "ChallengeName": "PASSWORD_VERIFIER",
                "ClientId": client_id,
                "ChallengeResponses": {
                    "USERNAME": resolved_username,
                    "PASSWORD_CLAIM_SECRET_BLOCK": secret_block_b64,
                    "TIMESTAMP": timestamp,
                    "PASSWORD_CLAIM_SIGNATURE": claim_sig,
                },
            },
        )

        return self._finalize_auth_response(
            verify_resp,
            client_id=client_id,
            fallback_email=username,
        )

    async def _login_password(
        self,
        username: str,
        password: str,
        client_id: str,
        *,
        signing_key: IgloohomeSigningKey | None = None,
    ) -> CognitoTokens:
        """Perform direct USER_PASSWORD_AUTH flow against Cognito."""
        resp = await self._cognito_request(
            "InitiateAuth",
            {
                "AuthFlow": "USER_PASSWORD_AUTH",
                "ClientId": client_id,
                "AuthParameters": {
                    "USERNAME": username,
                    "PASSWORD": password,
                },
                "ClientMetadata": _build_mobile_client_metadata(username, signing_key),
            },
        )
        return self._finalize_auth_response(
            resp,
            client_id=client_id,
            fallback_email=username,
            signing_key=signing_key,
        )

    def _finalize_auth_response(
        self,
        resp: dict[str, Any],
        *,
        client_id: str,
        fallback_email: str,
        signing_key: IgloohomeSigningKey | None = None,
    ) -> CognitoTokens:
        """Parse AuthenticationResult or raise IgloohomeMfaRequired."""
        if "AuthenticationResult" in resp:
            return CognitoTokens.from_auth_result(
                resp["AuthenticationResult"],
                client_id=client_id,
                fallback_email=fallback_email,
                device_uuid=signing_key.device_uuid if signing_key else "",
                signing_key_n=signing_key.modulus_hex if signing_key else "",
                signing_key_d=signing_key.private_exponent_hex if signing_key else "",
            )

        challenge_name = resp.get("ChallengeName", "")
        if challenge_name in MFA_CHALLENGES:
            raise IgloohomeMfaRequired(
                challenge_name=challenge_name,
                session=resp.get("Session", ""),
                challenge_parameters=resp.get("ChallengeParameters") or {},
                client_id=client_id,
                signing_key=signing_key,
            )

        raise IgloohomeAuthError(
            f"Unexpected Cognito authentication challenge: {challenge_name or 'unknown'}"
        )

    async def async_respond_to_mfa(
        self,
        *,
        challenge_name: str,
        session: str,
        challenge_parameters: dict[str, Any],
        code: str,
        client_id: str,
        fallback_email: str = "",
        signing_key: IgloohomeSigningKey | None = None,
    ) -> CognitoTokens:
        """Complete an SMS, Authenticator App, or Email OTP MFA challenge."""
        answer_key_map = {
            "SMS_MFA": "SMS_MFA_CODE",
            "SOFTWARE_TOKEN_MFA": "SOFTWARE_TOKEN_MFA_CODE",
            "EMAIL_OTP": "EMAIL_OTP_CODE",
        }
        answer_key = answer_key_map.get(challenge_name, "SMS_MFA_CODE")
        resolved_username = (
            challenge_parameters.get("USER_ID_FOR_SRP")
            or challenge_parameters.get("USERNAME")
            or fallback_email
        )

        payload: dict[str, Any] = {
            "ChallengeName": challenge_name,
            "ClientId": client_id,
            "Session": session,
            "ChallengeResponses": {
                "USERNAME": resolved_username,
                answer_key: code.strip(),
            },
        }
        if signing_key is not None or fallback_email:
            payload["ClientMetadata"] = _build_mobile_client_metadata(
                fallback_email or resolved_username, signing_key
            )

        resp = await self._cognito_request("RespondToAuthChallenge", payload)
        return self._finalize_auth_response(
            resp,
            client_id=client_id,
            fallback_email=fallback_email,
            signing_key=signing_key,
        )

    async def async_refresh_tokens(
        self,
        refresh_token: str,
        client_id: str,
        *,
        fallback_email: str = "",
        device_uuid: str = "",
        signing_key_n: str = "",
        signing_key_d: str = "",
    ) -> CognitoTokens:
        """Refresh access and ID tokens using a stored Cognito refresh token."""
        if not refresh_token:
            raise IgloohomeAuthError("Missing Cognito refresh token")

        resp = await self._cognito_request(
            "InitiateAuth",
            {
                "AuthFlow": "REFRESH_TOKEN_AUTH",
                "ClientId": client_id or self._client_ids[0],
                "AuthParameters": {
                    "REFRESH_TOKEN": refresh_token,
                },
            },
        )
        if "AuthenticationResult" not in resp:
            raise IgloohomeAuthError("Cognito refresh response missing AuthenticationResult")

        return CognitoTokens.from_auth_result(
            resp["AuthenticationResult"],
            client_id=client_id or self._client_ids[0],
            fallback_refresh_token=refresh_token,
            fallback_email=fallback_email,
            device_uuid=device_uuid,
            signing_key_n=signing_key_n,
            signing_key_d=signing_key_d,
        )
