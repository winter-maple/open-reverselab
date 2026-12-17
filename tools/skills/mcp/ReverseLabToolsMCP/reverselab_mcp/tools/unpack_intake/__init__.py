"""Unpack intake & Frida crypto evidence tools package.

Split from the monolithic 1,004-line unpack_intake.py into focused submodules
while preserving the exact public and test-internal module surface.
"""

from __future__ import annotations

from ._buffers import _buffer_bytes, _sidecar_dirs, extract_frida_buffers
from ._carve import (
    _candidate_offsets,
    _dex_candidate_size,
    _output_path,
    _pe_candidate_size,
    _sample_path,
    carve_payloads_from_dump,
)
from ._common import (
    EXPORTS_ROOT,
    SAMPLES_DIR,
    SCRIPTS_DIR,
    UNPACK_EXPORTS_DIR,
    UNPACKED_SAMPLES_DIR,
    _clean_comment,
    _dedupe,
    _entropy,
    _load_json,
    _messages_from_result,
    _read_source,
    _stamp,
)
from ._parser import (
    _crypto_evidence_from_messages,
    _event_matches,
    _hex_from_payload,
    _payloads,
    parse_android_crypto_unpack_result,
)
from ._replay import (
    _python_literal_bytes,
    _replay_script_text,
    make_crypto_replay_scaffold,
)
from ._solver import (
    _bytes_items,
    _candidate_output_path,
    _crypto_transform_candidates,
    _hash_candidates,
    _unpad_pkcs7,
    postprocess_frida_crypto_result,
    solve_crypto_from_evidence,
)

__all__ = [
    "EXPORTS_ROOT",
    "SAMPLES_DIR",
    "SCRIPTS_DIR",
    "UNPACK_EXPORTS_DIR",
    "UNPACKED_SAMPLES_DIR",
    "_buffer_bytes",
    "_bytes_items",
    "_candidate_offsets",
    "_candidate_output_path",
    "_clean_comment",
    "_crypto_evidence_from_messages",
    "_crypto_transform_candidates",
    "_dedupe",
    "_dex_candidate_size",
    "_entropy",
    "_event_matches",
    "_hash_candidates",
    "_hex_from_payload",
    "_load_json",
    "_messages_from_result",
    "_output_path",
    "_payloads",
    "_pe_candidate_size",
    "_python_literal_bytes",
    "_read_source",
    "_replay_script_text",
    "_sample_path",
    "_sidecar_dirs",
    "_stamp",
    "_unpad_pkcs7",
    "carve_payloads_from_dump",
    "extract_frida_buffers",
    "make_crypto_replay_scaffold",
    "parse_android_crypto_unpack_result",
    "postprocess_frida_crypto_result",
    "solve_crypto_from_evidence",
]
