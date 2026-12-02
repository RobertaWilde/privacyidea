# SPDX-FileCopyrightText: 2026 NetKnights GmbH <https://netknights.it>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bulk import and export of tokens."""

import base64
import hashlib
import hmac
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime

from cryptography.fernet import Fernet, InvalidToken

from privacyidea.lib.error import ConflictError, ParameterError, TokenAdminError
from privacyidea.lib.tokenclass import TokenClass
from privacyidea.lib.user import User
from privacyidea.models import Token, db
from privacyidea.models.token import TOKENINFO_TYPE_SUFFIX

from privacyidea.lib.token.query import create_tokenclass_object, get_one_token

log = logging.getLogger(__name__)

# The export contains the key material of the token in clear text and an encrypted
# export additionally protects the whole file. The per-token checksum makes sure
# that the key material survives the transfer to a new deployment unchanged.
KEY_MATERIAL_CHECKSUM_FIELD = "_key_material_checksum"
KEY_MATERIAL_ALGORITHM_FIELD = "_key_material_algorithm"
KEY_MATERIAL_ALGORITHM = "sha256"
TOKEN_EXPORT_FORMAT = "privacyidea-token-export"
TOKEN_EXPORT_VERSION = 1


def _canonical_value(value):
    """Return a JSON-serializable representation for a checksum input."""
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    if isinstance(value, dict):
        return {str(key): _canonical_value(item) for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))}
    if isinstance(value, (list, tuple)):
        return [_canonical_value(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


def get_key_material_checksum(token_data: dict) -> str:
    """
    Calculate the checksum over the key material of an exported token.

    The checksum covers the serial, type, OTP key and OTP length as well as the
    complete token info (including the ``<key>.type`` entries). The token info
    holds the secrets of token types without an OTP key, e.g. the private key
    of a Push token or the certificate and private key of a certificate token,
    so those are protected too. Values are canonicalized before hashing, so
    the checksum does not depend on the order of dictionary keys.
    """
    material = {
        "serial": token_data.get("serial"),
        "type": (token_data.get("type") or "").lower(),
        "otpkey": token_data.get("otpkey") or "",
        "otplen": token_data.get("otplen"),
        "_hashed_pin": token_data.get("_hashed_pin"),
        "info_list": token_data.get("info_list") or {},
    }
    canonical = json.dumps(_canonical_value(material), sort_keys=True,
                           separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def add_key_material_checksum(token_data: dict) -> dict:
    """Add or replace the key material checksum of an exported token entry."""
    token_data[KEY_MATERIAL_CHECKSUM_FIELD] = get_key_material_checksum(token_data)
    token_data[KEY_MATERIAL_ALGORITHM_FIELD] = KEY_MATERIAL_ALGORITHM
    return token_data


def verify_key_material_checksum(token_data: dict) -> tuple[str | None, str | None]:
    """
    Verify the checksum of one exported token entry.

    :return: a ``(serial, reason)`` tuple. ``reason`` is None if the checksum is
        valid. If the entry carries no checksum, reason is ``"missing"``. If
        the checksum does not match, reason is ``"mismatch"``.
    """
    serial = token_data.get("serial") or "<no serial>"
    expected = token_data.get(KEY_MATERIAL_CHECKSUM_FIELD)
    if expected is None:
        return serial, "missing"
    algorithm = token_data.get(KEY_MATERIAL_ALGORITHM_FIELD, KEY_MATERIAL_ALGORITHM)
    if algorithm != KEY_MATERIAL_ALGORITHM:
        return serial, f"unsupported algorithm {algorithm!r}"
    if not isinstance(expected, str) or not hmac.compare_digest(expected, get_key_material_checksum(token_data)):
        return serial, "mismatch"
    return serial, None


def _collect_integrity_errors(tokens: list[dict], require_integrity: bool) -> list[tuple[str, str]]:
    """Return the ``(serial, reason)`` entries whose key material can not be verified."""
    errors = []
    for token_data in tokens:
        if not isinstance(token_data, dict):
            errors.append(("<invalid entry>", "not a token dictionary"))
            continue
        if not require_integrity and KEY_MATERIAL_CHECKSUM_FIELD not in token_data:
            # Legacy exports without a checksum stay importable through the old CLI/API path.
            continue
        serial, reason = verify_key_material_checksum(token_data)
        if reason:
            errors.append((serial, reason))
    return errors


def _format_integrity_error(errors: list[tuple[str, str]]) -> str:
    details = ", ".join(f"{serial} ({reason})" for serial, reason in errors)
    return (f"Key material integrity check failed for token(s): {details}. "
            f"No tokens were imported.")


def create_export_bundle(token_dicts: list[dict], failed_tokens: list[str] | None = None,
                         created: str | None = None) -> dict:
    """
    Wrap exported token dictionaries in a versioned bundle.

    Each token entry carries its own key material checksum. The manifest repeats
    the checksums, so a truncated or reordered export can be detected before
    anything is written on the destination system.
    """
    entries = [add_key_material_checksum(dict(entry)) for entry in token_dicts]
    manifest_tokens = {
        entry.get("serial"): {KEY_MATERIAL_ALGORITHM_FIELD: KEY_MATERIAL_ALGORITHM,
                              KEY_MATERIAL_CHECKSUM_FIELD: entry.get(KEY_MATERIAL_CHECKSUM_FIELD)}
        for entry in entries if entry.get("serial")
    }
    return {
        "format": TOKEN_EXPORT_FORMAT,
        "version": TOKEN_EXPORT_VERSION,
        "created": created or datetime.now(UTC).isoformat(timespec="seconds"),
        "tokens": entries,
        "failed_tokens": sorted(failed_tokens or []),
        "manifest": {
            "algorithm": KEY_MATERIAL_ALGORITHM,
            "token_count": len(entries),
            "tokens": manifest_tokens,
        },
    }


def encrypt_export_bundle(bundle: dict, key: str) -> str:
    """Encrypt a token export bundle with a Fernet key, like the ``pi`` CLI format."""
    payload = json.dumps(bundle, default=repr)
    return Fernet(key).encrypt(payload.encode("utf-8")).decode("ascii")


def decrypt_export_data(data: str | bytes, key: str) -> dict | list:
    """Decrypt and parse a Fernet-protected token export."""
    try:
        decrypted = Fernet(key).decrypt(data)
    except (InvalidToken, ValueError) as error:
        raise ParameterError(f"Could not decrypt the token export: {error}") from error
    try:
        return json.loads(decrypted.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ParameterError(f"Could not parse the decrypted token export: {error}") from error


def get_tokens_from_import_data(data: dict | list) -> list[dict]:
    """
    Extract the token entries from the supported import payloads.

    A versioned bundle (``format: privacyidea-token-export``), a dictionary with
    ``tokens`` and a plain list of token dictionaries are accepted.
    """
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        tokens = data.get("tokens")
        if isinstance(tokens, list):
            return tokens
    raise ParameterError("The token import data does not contain a token list.")


def _verify_manifest(tokens: list[dict], manifest: dict | None) -> list[tuple[str, str]]:
    """Verify the token entries against the checksums repeated in the manifest."""
    if not isinstance(manifest, dict):
        return []
    manifest_tokens = manifest.get("tokens")
    if not isinstance(manifest_tokens, dict):
        return []
    errors = []
    for token_data in tokens:
        if not isinstance(token_data, dict):
            continue
        serial = token_data.get("serial")
        manifest_entry = manifest_tokens.get(serial)
        if not isinstance(manifest_entry, dict):
            errors.append((serial or "<no serial>", "missing from manifest"))
            continue
        expected = manifest_entry.get(KEY_MATERIAL_CHECKSUM_FIELD)
        if expected is not None and not hmac.compare_digest(
                str(expected), str(token_data.get(KEY_MATERIAL_CHECKSUM_FIELD))):
            errors.append((serial, "does not match the manifest"))
    return errors


def verify_export_manifest(tokens: list[dict], manifest: dict | None) -> list[tuple[str, str]]:
    """Return the entries of a bundle whose checksum or presence contradicts its manifest."""
    if not isinstance(manifest, dict):
        return []
    errors = []
    expected_count = manifest.get("token_count")
    if isinstance(expected_count, int) and expected_count != len(tokens):
        errors.append(("<bundle>", f"manifest lists {expected_count} tokens, but the bundle has {len(tokens)}"))
    errors.extend(_verify_manifest(tokens, manifest))
    return errors


def import_tokens_from_bundle(bundle: dict | list, update_existing_tokens: bool = True,
                             assign_to_user: bool = True, conflict: str | None = None,
                             require_integrity: bool = True) -> TokenImportResult:
    """
    Import a versioned export bundle or a plain list of token dictionaries.

    The manifest of a bundle is checked before the token entries are passed to
    :func:`import_tokens`, so a bundle whose entries were dropped or altered is
    refused as a whole with the affected serials in the error message.
    """
    tokens = get_tokens_from_import_data(bundle)
    manifest = bundle.get("manifest") if isinstance(bundle, dict) else None
    manifest_errors = verify_export_manifest(tokens, manifest)
    if manifest_errors:
        raise TokenAdminError(_format_integrity_error(manifest_errors))
    return import_tokens(tokens, update_existing_tokens=update_existing_tokens,
                         assign_to_user=assign_to_user, conflict=conflict,
                         require_integrity=require_integrity)

@dataclass(frozen=True)
class TokenImportResult:
    successful_tokens: list[str]
    updated_tokens: list[str]
    skipped_tokens: list[str] = field(default_factory=list)
    # Serials of tokens that could not be imported. A None entry marks a malformed
    # source entry that had no serial to report.
    failed_tokens: list[str | None] = field(default_factory=list)


@dataclass(frozen=True)
class TokenExportResult:
    """Result of a bulk token export operation."""
    successful_tokens: list[dict]  # List of token dicts as returned by TokenClass.export_token()
    failed_tokens: list[str]  # List of serial numbers of tokens for which the export failed


def export_tokens(tokens: list[TokenClass], export_user: bool = True) -> TokenExportResult:
    """
    Export a list of tokens.
    """
    success = []
    failed = []
    for token in tokens:
        try:
            exported = token.export_token(export_user=export_user)
            exported["realms"] = token.get_realms()
            add_key_material_checksum(exported)
            success.append(exported)
        except Exception as ex:
            log.error(f"Failed to export token {token.get_serial()}: {ex}")
            failed.append(token.get_serial())
    return TokenExportResult(successful_tokens=success, failed_tokens=failed)


def import_tokens(tokens: list[dict], update_existing_tokens: bool = True,
                  assign_to_user: bool = True, conflict: str | None = None,
                  require_integrity: bool = False) -> TokenImportResult:
    """
    Import a list of token dictionaries.

    :param tokens: list of dict with token information
    :param update_existing_tokens: If True, existing tokens will be updated with the new data.
    :param assign_to_user: If True, the user from the token data will be assigned to the token.
    :param conflict: How to handle an existing token with the same serial:
        ``"overwrite"`` updates it, ``"skip"`` leaves it untouched and
        ``"error"`` refuses the whole import. If omitted, the legacy
        ``update_existing_tokens`` behavior is used.
    :param require_integrity: If True, every entry must carry a valid key material
        checksum. Checksums that are present are always verified, even if this
        is False, so a corrupted entry never overwrites an existing token.
    :return: the result with the imported, updated, skipped and failed serials
    :raises TokenAdminError: if the key material checksum of at least one entry
        is missing or does not match. Nothing is imported in that case.
    :raises ConflictError: if ``conflict="error"`` and at least one serial
        already exists. Nothing is imported in that case.
    """
    if not isinstance(tokens, list):
        raise ParameterError("The token import data must be a list of token entries.")
    if conflict not in (None, "overwrite", "skip", "error"):
        raise ParameterError(f"Unknown conflict handling mode {conflict!r}. "
                             f"Use overwrite, skip or error.")

    integrity_errors = _collect_integrity_errors(tokens, require_integrity)
    if integrity_errors:
        raise TokenAdminError(_format_integrity_error(integrity_errors))

    if conflict == "error":
        existing_serials = sorted({
            token_info_dict.get("serial")
            for token_info_dict in tokens
            if isinstance(token_info_dict, dict) and token_info_dict.get("serial")
            and get_one_token(serial=token_info_dict.get("serial"), silent_fail=True)
        })
        if existing_serials:
            raise ConflictError(f"The following token(s) already exist: "
                                f"{', '.join(existing_serials)}. No tokens were imported.")

    if conflict == "overwrite":
        update_existing_tokens = True
    elif conflict == "skip":
        update_existing_tokens = False

    successful_tokens = []
    updated_tokens = []
    skipped_tokens = []
    failed_tokens = []

    for token_info_dict in tokens:
        if not isinstance(token_info_dict, dict):
            log.error("Token entry is not a dictionary. Skipping.")
            failed_tokens.append(None)
            continue
        serial = token_info_dict.get("serial")

        # Validate serial early
        if not serial:
            log.error("Token entry is missing a serial number. Skipping.")
            # No serial to report for this entry; None marks a malformed entry in the result
            failed_tokens.append(None)
            continue

        if conflict == "skip" and get_one_token(serial=serial, silent_fail=True):
            log.info(f"Token with serial {serial} already exists and is skipped.")
            skipped_tokens.append(serial)
            continue

        existing_token = get_one_token(serial=serial, silent_fail=True)
        if existing_token and conflict == "overwrite":
            incoming_type = (token_info_dict.get("type") or "").lower()
            if incoming_type and existing_token.type.lower() != incoming_type:
                log.error(f"Token with serial {serial} exists as type {existing_token.type}, "
                          f"but the import contains type {incoming_type}. Skipping.")
                failed_tokens.append(serial)
                continue
        # We check if there is no existing token or if we want to update existing tokens
        if not existing_token or update_existing_tokens:
            created = False
            # We create a new token, if there is no existing token
            if not existing_token:
                # A type is only required when creating a new token; updates may omit it
                token_type = token_info_dict.get("type")
                if not token_type:
                    log.error(f"Token entry for serial {serial} is missing a type. Skipping.")
                    failed_tokens.append(serial)
                    continue
                try:
                    db_token = Token(serial, tokentype=token_type.lower())
                    db_token.save()
                    created = True
                    token = create_tokenclass_object(db_token)
                except Exception as e:
                    log.error(f"Could not create token {serial}: {e}")
                    failed_tokens.append(serial)
                    # Remove the row if it was already persisted before the failure
                    if created:
                        db_token.delete()
                    continue
            # We use the existing token and update it
            else:
                token = existing_token

            # Assign the user, if wanted and if there is a user in the token info dict
            if assign_to_user and token_info_dict.get("user"):
                try:
                    owner = User(login=token_info_dict.get("user").get("login"),
                                 resolver=token_info_dict.get("user").get("resolver"),
                                 realm=token_info_dict.get("user").get("realm"),
                                 uid=token_info_dict.get("user").get("uid"))
                    token.add_user(owner, override=True)
                except Exception as e:
                    log.error(f"Could not assign user to token {serial}: {e}. "
                              f"The token will not be imported.")
                    failed_tokens.append(serial)
                    if created:
                        token.delete_token()
                    continue
            try:
                token.import_token(token_info_dict)
                if token_info_dict.get("realms"):
                    token.set_realms(token_info_dict.get("realms"))
            except Exception as e:
                log.exception(f"Could not import token {serial}: {e}")
                failed_tokens.append(serial)
                if created:
                    token.delete_token()
                continue

            if not existing_token:
                successful_tokens.append(serial)
            else:
                updated_tokens.append(serial)
        else:
            log.info(f"Token with serial {serial} already exists.")
            if conflict == "skip":
                skipped_tokens.append(serial)
            else:
                failed_tokens.append(serial)
    return TokenImportResult(successful_tokens=successful_tokens, updated_tokens=updated_tokens,
                             skipped_tokens=skipped_tokens, failed_tokens=failed_tokens)


# A revoked token is locked, but its encrypted token info is re-encrypted as well: it must not stay under a key the
# operator is retiring. The lock check of write_tokeninfo is skipped for that.
_write_tokeninfo_of_locked_token = TokenClass.write_tokeninfo.__wrapped__


def update_token_from_export(token_data: dict) -> str:
    """
    Write an entry of a token export, e.g. the YAML export of the token janitors, to the existing token with the
    same serial. This re-encrypts the secrets of the token with the current encryption key.

    The entry is written like an import writes it (TokenClass.import_token), not through the enrollment update of
    the token type: the OTP key, the OTP length and the description are stored, and of the token info only the
    entries that are stored encrypted (marked "<key>.type: password"), so they are encrypted with the current key.
    The other token info entries are not written back: TAN lists, use counters and the like may have changed since
    the export. The OTP counter, the fail counter, the token kind, the active flag and the rollout state are kept;
    the OTP counter takes the counter of the entry if that is higher. The owner of the entry is ignored. A revoked
    token is re-encrypted as well.

    Not re-encrypted, because the export does not contain them in clear text: the PIN of an mOTP token and PINs that
    are stored encrypted.

    :param token_data: the entry of the export
    :return: the serial of the updated token
    :raises ParameterError: if the entry has no serial or its counter is not a number
    :raises ValueError: if the OTP length of the entry is not a number
    :raises ResourceNotFoundError: if there is no token with the serial of the entry
    """
    serial = token_data.get("serial")
    if not serial:
        # Looking the token up without a serial would find every token
        raise ParameterError("The entry has no serial.")
    token = get_one_token(serial=serial)
    otp_count = token.token.count or 0
    exported_otp_count = token_data.get("counter")
    if exported_otp_count not in (None, ""):
        try:
            otp_count = max(otp_count, int(exported_otp_count))
        except (TypeError, ValueError):
            raise ParameterError(f"The counter {exported_otp_count!r} of the entry is not a number")
    otp_length = token_data.get("otplen")
    if otp_length not in (None, ""):
        # Checked before the token is changed
        otp_length = int(otp_length)
    token_info = token_data.get("info_list") or {}
    encrypted_info = {key: value for key, value in token_info.items()
                      if token_info.get(f"{key}{TOKENINFO_TYPE_SUFFIX}") == "password"}
    try:
        if "otpkey" in token_data:
            # Token.set_otpkey() resets the OTP counter, it is put back below
            token.token.set_otpkey(token_data.get("otpkey") or "", reset_failcount=False)
        if otp_length not in (None, ""):
            token.token.otplen = otp_length
        if "description" in token_data:
            token.token.description = token_data.get("description") or ""
        for key, value in encrypted_info.items():
            _write_tokeninfo_of_locked_token(token, key, value, value_type="password", commit_db_session=False)
        token.token.count = otp_count
        token.save()
    except Exception:
        db.session.rollback()
        raise
    return serial
