#!/usr/bin/env python3
"""Fetch and verify one public OCI image without a container engine.

The client resolves a tag or digest through the OCI Distribution HTTP API,
selects the requested platform from a multi-platform index, verifies every
SHA-256 content digest, and writes a standards-compliant OCI image layout for
umoci.  Offline mode performs a complete local integrity check and never opens
a network connection.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, BinaryIO, Iterable

INDEX_MEDIA_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_MEDIA_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
ACCEPT_MANIFESTS = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
REFERENCE_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._/:@-]+$")
USER_AGENT = "DefenderOS-OCI-Acquisition/1.0"

CONFIG_MEDIA_TYPES = {
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
}
LAYER_MEDIA_TYPES = {
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
}
MAX_METADATA_BYTES = 32 * 1024 * 1024
MAX_AUTH_BYTES = 1024 * 1024
MAX_CONFIG_BYTES = 16 * 1024 * 1024
MAX_LAYER_BYTES = 16 * 1024 * 1024 * 1024
MAX_TOTAL_LAYER_BYTES = 32 * 1024 * 1024 * 1024
MAX_LAYERS = 128


class AcquisitionError(RuntimeError):
    pass


@dataclass(frozen=True)
class ImageReference:
    requested: str
    registry: str
    repository: str
    selector: str
    selector_is_digest: bool

    @property
    def canonical_name(self) -> str:
        return f"{self.registry}/{self.repository}"


@dataclass(frozen=True)
class HttpPayload:
    body: bytes
    media_type: str
    digest_header: str


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTPS downgrade and avoid forwarding bearer tokens cross-host."""

    def redirect_request(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str,
        headers: Any, newurl: str,
    ) -> urllib.request.Request | None:
        old = urllib.parse.urlparse(req.full_url)
        new = urllib.parse.urlparse(newurl)
        if old.scheme == "https" and new.scheme != "https":
            fail(f"registry redirect attempted an HTTPS downgrade: {newurl}")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None and old.netloc.lower() != new.netloc.lower():
            redirected.remove_header("Authorization")
        return redirected


def fail(message: str) -> "NoReturn":  # type: ignore[name-defined]
    raise AcquisitionError(message)


def parse_reference(raw: str) -> ImageReference:
    value = raw.strip()
    if not REFERENCE_RE.fullmatch(value) or "://" in value:
        fail(f"unsafe OCI image reference: {raw!r}")

    selector_is_digest = False
    if "@" in value:
        name, selector = value.rsplit("@", 1)
        selector = f"sha256:{selector.split(':', 1)[1]}" if selector.startswith("sha256:") else selector
        if not DIGEST_RE.fullmatch(selector):
            fail(f"only SHA-256 manifest digests are accepted: {selector}")
        selector_is_digest = True
    else:
        slash = value.rfind("/")
        colon = value.rfind(":")
        if colon > slash:
            name, selector = value[:colon], value[colon + 1 :]
        else:
            name, selector = value, "latest"
        if not re.fullmatch(r"[0-9A-Za-z_][0-9A-Za-z._-]{0,127}", selector):
            fail(f"unsafe OCI tag: {selector}")

    parts = name.split("/")
    if not all(parts) or any(part in {".", ".."} for part in parts):
        fail(f"unsafe OCI repository path: {name}")
    first = parts[0]
    if "." in first or ":" in first or first == "localhost":
        registry = first
        repository_parts = parts[1:]
    else:
        # The unqualified public ReDroid reference is hosted by this registry.
        registry = "registry-1.docker.io"
        repository_parts = parts
    if not repository_parts:
        fail(f"OCI repository is missing from reference: {raw}")
    if registry == "registry-1.docker.io" and len(repository_parts) == 1:
        repository_parts.insert(0, "library")
    repository = "/".join(repository_parts)
    if not re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*", repository):
        fail(f"OCI repository must be lowercase and normalized: {repository}")
    return ImageReference(value, registry, repository, selector, selector_is_digest)


def digest_bytes(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def digest_path(layout: pathlib.Path, digest: str) -> pathlib.Path:
    match = DIGEST_RE.fullmatch(digest)
    if not match:
        fail(f"invalid SHA-256 digest: {digest}")
    return layout / "blobs" / "sha256" / match.group(1)


def parse_media_type(value: str) -> str:
    return value.split(";", 1)[0].strip().lower()


def parse_bearer_challenge(value: str) -> dict[str, str]:
    if not value.lower().startswith("bearer "):
        fail("registry requires an unsupported authentication scheme")
    fields: dict[str, str] = {}
    remainder = value[7:]
    for match in re.finditer(r'(\w+)=(?:"([^"]*)"|([^,\s]+))', remainder):
        fields[match.group(1).lower()] = match.group(2) if match.group(2) is not None else match.group(3)
    realm = fields.get("realm", "")
    if not realm.startswith("https://"):
        fail(f"registry authentication realm must use HTTPS: {realm}")
    return fields


class RegistryClient:
    def __init__(self, reference: ImageReference, timeout: int, retries: int, allow_http_localhost: bool) -> None:
        self.reference = reference
        self.timeout = timeout
        self.retries = retries
        self.token = ""
        self.scheme = "https"
        if allow_http_localhost and reference.registry.split(":", 1)[0] in {"127.0.0.1", "localhost", "::1"}:
            self.scheme = "http"
        self.context = ssl.create_default_context()
        self.opener = urllib.request.build_opener(
            SafeRedirectHandler(),
            urllib.request.HTTPSHandler(context=self.context),
            urllib.request.HTTPHandler(),
        )

    def _request_once(
        self,
        url: str,
        headers: dict[str, str],
        output: BinaryIO | None = None,
        progress_label: str = "",
        expected_size: int = 0,
    ) -> tuple[bytes, dict[str, str]]:
        effective = {"User-Agent": USER_AGENT, **headers}
        if self.token:
            effective["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(url, headers=effective, method="GET")
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                response_headers = {key.lower(): value for key, value in response.headers.items()}
                declared_length = response_headers.get("content-length", "")
                try:
                    content_length = int(declared_length) if declared_length else 0
                except ValueError:
                    fail(f"registry returned an invalid Content-Length: {declared_length!r}")
                if content_length < 0:
                    fail("registry returned a negative Content-Length")
                if output is None:
                    if content_length > MAX_METADATA_BYTES:
                        fail(f"registry metadata response exceeds {MAX_METADATA_BYTES} bytes")
                    body = response.read(MAX_METADATA_BYTES + 1)
                    if len(body) > MAX_METADATA_BYTES:
                        fail(f"registry metadata response exceeds {MAX_METADATA_BYTES} bytes")
                    if content_length and len(body) != content_length:
                        fail(f"registry metadata length mismatch: expected {content_length}, received {len(body)}")
                    return body, response_headers
                if content_length and expected_size and content_length != expected_size:
                    fail(f"registry blob length mismatch: expected {expected_size}, declared {content_length}")
                received = 0
                next_percentage = 10
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    output.write(chunk)
                    received += len(chunk)
                    if expected_size and received > expected_size:
                        fail(f"registry blob exceeded its declared size of {expected_size} bytes")
                    if progress_label and expected_size >= 16 * 1024 * 1024:
                        percentage = min(100, int(received * 100 / expected_size))
                        if percentage >= next_percentage:
                            print(
                                f"  {progress_label}: {percentage}% ({received / (1024 * 1024):.1f} MiB)",
                                file=sys.stderr,
                                flush=True,
                            )
                            next_percentage = ((percentage // 10) + 1) * 10
                return b"", response_headers
        except urllib.error.HTTPError as exc:
            if exc.code == 401 and not self.token:
                challenge = exc.headers.get("WWW-Authenticate", "")
                fields = parse_bearer_challenge(challenge)
                query = {}
                if fields.get("service"):
                    query["service"] = fields["service"]
                query["scope"] = fields.get("scope") or f"repository:{self.reference.repository}:pull"
                auth_url = fields["realm"] + "?" + urllib.parse.urlencode(query)
                auth_request = urllib.request.Request(auth_url, headers={"User-Agent": USER_AGENT}, method="GET")
                with self.opener.open(auth_request, timeout=self.timeout) as auth_response:
                    auth_bytes = auth_response.read(MAX_AUTH_BYTES + 1)
                if len(auth_bytes) > MAX_AUTH_BYTES:
                    fail("registry authentication response is too large")
                auth_payload = load_json_bytes(auth_bytes, "registry authentication response")
                token = str(auth_payload.get("token") or auth_payload.get("access_token") or "")
                if not token:
                    fail("registry authentication response did not contain an access token")
                self.token = token
                return self._request_once(url, headers, output, progress_label, expected_size)
            detail = exc.read(4096).decode("utf-8", "replace")
            fail(f"registry request failed with HTTP {exc.code}: {url}\n{detail}")
        except urllib.error.URLError as exc:
            fail(f"registry request failed: {url}: {exc.reason}")

    def request(
        self,
        path: str,
        headers: dict[str, str],
        output: BinaryIO | None = None,
        progress_label: str = "",
        expected_size: int = 0,
    ) -> tuple[bytes, dict[str, str]]:
        url = f"{self.scheme}://{self.reference.registry}{path}"
        last: Exception | None = None
        for attempt in range(1, self.retries + 1):
            try:
                if output is not None:
                    output.seek(0)
                    output.truncate(0)
                return self._request_once(url, headers, output, progress_label, expected_size)
            except AcquisitionError as exc:
                last = exc
                if attempt == self.retries:
                    break
                time.sleep(min(10, 2 ** (attempt - 1)))
        assert last is not None
        raise last

    def manifest(self, selector: str) -> HttpPayload:
        quoted = urllib.parse.quote(selector, safe=":@")
        path = f"/v2/{self.reference.repository}/manifests/{quoted}"
        body, headers = self.request(path, {"Accept": ACCEPT_MANIFESTS})
        media_type = parse_media_type(headers.get("content-type", ""))
        if not media_type:
            try:
                media_type = str(json.loads(body).get("mediaType", "")).lower()
            except Exception:
                media_type = ""
        return HttpPayload(body=body, media_type=media_type, digest_header=headers.get("docker-content-digest", ""))

    def blob(self, digest: str, destination: pathlib.Path, expected_size: int) -> None:
        match = DIGEST_RE.fullmatch(digest)
        if not match:
            fail(f"invalid blob digest: {digest}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.is_file():
            if verify_blob(destination, digest, expected_size):
                return
            destination.unlink()
        temporary = destination.with_name(destination.name + ".partial-" + uuid.uuid4().hex)
        try:
            print(
                f"Downloading OCI blob {digest} ({expected_size / (1024 * 1024):.1f} MiB)",
                file=sys.stderr,
                flush=True,
            )
            with temporary.open("wb") as stream:
                self.request(
                    f"/v2/{self.reference.repository}/blobs/{urllib.parse.quote(digest, safe=':')}",
                    {},
                    stream,
                    digest[:19],
                    expected_size,
                )
                stream.flush()
                os.fsync(stream.fileno())
            if not verify_blob(temporary, digest, expected_size):
                fail(f"downloaded blob failed digest or size validation: {digest}")
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)


def load_json_bytes(payload: bytes, description: str) -> dict[str, Any]:
    try:
        value = json.loads(payload)
    except Exception as exc:
        fail(f"{description} is not valid JSON: {exc}")
    if not isinstance(value, dict):
        fail(f"{description} must be a JSON object")
    return value


def descriptor_digest(descriptor: dict[str, Any], description: str) -> str:
    digest = str(descriptor.get("digest", ""))
    if not DIGEST_RE.fullmatch(digest):
        fail(f"{description} has an invalid digest: {digest}")
    return digest


def descriptor_size(descriptor: dict[str, Any], description: str) -> int:
    try:
        size = int(descriptor.get("size", -1))
    except Exception:
        size = -1
    if size < 0:
        fail(f"{description} has an invalid size")
    return size


def verify_payload(payload: HttpPayload, requested_digest: str = "") -> str:
    computed = digest_bytes(payload.body)
    if payload.digest_header:
        if not DIGEST_RE.fullmatch(payload.digest_header):
            fail(f"registry returned an invalid manifest digest header: {payload.digest_header}")
        if payload.digest_header != computed:
            fail(f"manifest digest header mismatch: expected {payload.digest_header}, received {computed}")
    if requested_digest and requested_digest != computed:
        fail(f"requested manifest digest mismatch: expected {requested_digest}, received {computed}")
    return computed


def select_platform(index: dict[str, Any], os_name: str, architecture: str, variant: str) -> dict[str, Any]:
    candidates = []
    for item in index.get("manifests", []):
        if not isinstance(item, dict):
            continue
        platform = item.get("platform") or {}
        if platform.get("os") != os_name or platform.get("architecture") != architecture:
            continue
        item_variant = str(platform.get("variant") or "")
        if variant and item_variant != variant:
            continue
        candidates.append(item)
    if len(candidates) != 1:
        fail(f"OCI index must contain exactly one {os_name}/{architecture}{('/' + variant) if variant else ''} manifest; found {len(candidates)}")
    return candidates[0]


def atomic_json(path: pathlib.Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    os.close(fd)
    temporary = pathlib.Path(name)
    try:
        temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def write_blob(layout: pathlib.Path, digest: str, payload: bytes) -> pathlib.Path:
    if digest_bytes(payload) != digest:
        fail(f"cannot write manifest blob with mismatched digest: {digest}")
    destination = digest_path(layout, digest)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_file() and verify_blob(destination, digest, len(payload)):
        return destination
    fd, name = tempfile.mkstemp(prefix=destination.name + ".", dir=destination.parent)
    os.close(fd)
    temporary = pathlib.Path(name)
    try:
        temporary.write_bytes(payload)
        os.chmod(temporary, 0o644)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    return destination


def verify_blob(path: pathlib.Path, digest: str, expected_size: int) -> bool:
    if not path.is_file() or path.stat().st_size != expected_size:
        return False
    expected = DIGEST_RE.fullmatch(digest)
    if not expected:
        return False
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest() == expected.group(1)


def validate_manifest_document(document: dict[str, Any]) -> list[dict[str, Any]]:
    schema = document.get("schemaVersion")
    if schema != 2:
        fail(f"unsupported image manifest schemaVersion: {schema}")
    config = document.get("config")
    layers = document.get("layers")
    if not isinstance(config, dict) or not isinstance(layers, list) or not layers:
        fail("image manifest must contain one config descriptor and at least one layer")
    if len(layers) > MAX_LAYERS:
        fail(f"image manifest contains too many layers: {len(layers)}")

    config_digest = descriptor_digest(config, "configuration descriptor")
    config_size = descriptor_size(config, "configuration descriptor")
    config_media = str(config.get("mediaType", "")).lower()
    if config_media not in CONFIG_MEDIA_TYPES:
        fail(f"unsupported image configuration media type: {config_media or '<blank>'}")
    if config_size > MAX_CONFIG_BYTES:
        fail(f"image configuration is too large: {config_size} bytes ({config_digest})")

    descriptors = [config]
    total_layer_size = 0
    for index, layer in enumerate(layers):
        if not isinstance(layer, dict):
            fail("image layer descriptor must be an object")
        digest = descriptor_digest(layer, f"layer descriptor {index}")
        size = descriptor_size(layer, f"layer descriptor {index}")
        media_type = str(layer.get("mediaType", "")).lower()
        if media_type not in LAYER_MEDIA_TYPES:
            fail(f"unsupported image layer media type: {media_type or '<blank>'} ({digest})")
        if size <= 0 or size > MAX_LAYER_BYTES:
            fail(f"image layer size is outside the admitted range: {size} bytes ({digest})")
        total_layer_size += size
        if total_layer_size > MAX_TOTAL_LAYER_BYTES:
            fail(f"compressed image layers exceed {MAX_TOTAL_LAYER_BYTES} bytes")
        descriptors.append(layer)
    return descriptors


def validate_local_layout(layout: pathlib.Path, state: dict[str, Any], requested: str) -> None:
    if state.get("schema") != "defenderos-oci-artifact-cache-v1":
        fail("offline OCI cache state has an unsupported schema")
    if state.get("requested_reference") != requested:
        fail(f"offline OCI cache was created for {state.get('requested_reference')!r}, not {requested!r}")
    if pathlib.Path(str(state.get("oci_layout", ""))).resolve() != layout.resolve():
        fail("offline OCI cache state points to a different layout")
    index_path = layout / "index.json"
    layout_path = layout / "oci-layout"
    if not index_path.is_file() or not layout_path.is_file():
        fail(f"offline OCI layout is incomplete: {layout}")
    try:
        oci_layout = json.loads(layout_path.read_text(encoding="utf-8"))
        index = json.loads(index_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail(f"offline OCI layout metadata is invalid: {exc}")
    if oci_layout.get("imageLayoutVersion") != "1.0.0":
        fail("offline OCI layout has an unsupported version")
    manifests = index.get("manifests")
    if not isinstance(manifests, list) or len(manifests) != 1:
        fail("offline OCI index must reference exactly one image manifest")
    manifest_descriptor = manifests[0]
    manifest_digest = descriptor_digest(manifest_descriptor, "offline manifest descriptor")
    manifest_size = descriptor_size(manifest_descriptor, "offline manifest descriptor")
    manifest_path = digest_path(layout, manifest_digest)
    if not verify_blob(manifest_path, manifest_digest, manifest_size):
        fail("offline OCI manifest blob failed integrity validation")
    manifest = load_json_bytes(manifest_path.read_bytes(), "offline image manifest")
    for descriptor in validate_manifest_document(manifest):
        digest = descriptor_digest(descriptor, "offline image descriptor")
        size = descriptor_size(descriptor, "offline image descriptor")
        if not verify_blob(digest_path(layout, digest), digest, size):
            fail(f"offline OCI blob failed integrity validation: {digest}")
    if state.get("manifest_digest") != manifest_digest:
        fail("offline OCI state manifest digest does not match the layout")


def acquire(args: argparse.Namespace) -> dict[str, Any]:
    reference = parse_reference(args.reference)
    os_name, architecture, variant = parse_platform(args.platform)
    cache_root = pathlib.Path(args.cache_root).resolve()
    state_path = pathlib.Path(args.output_state).resolve()

    if args.offline:
        if not state_path.is_file():
            fail(f"offline OCI state is missing: {state_path}")
        state = json.loads(state_path.read_text(encoding="utf-8-sig"))
        layout = pathlib.Path(str(state.get("oci_layout", ""))).resolve()
        validate_local_layout(layout, state, reference.requested)
        return state

    client = RegistryClient(reference, args.timeout, args.retries, args.allow_http_localhost)
    top = client.manifest(reference.selector)
    top_digest = verify_payload(top, reference.selector if reference.selector_is_digest else "")
    top_doc = load_json_bytes(top.body, "OCI manifest response")
    top_media = top.media_type or str(top_doc.get("mediaType", "")).lower()

    index_digest = ""
    if top_media in INDEX_MEDIA_TYPES or "manifests" in top_doc:
        index_digest = top_digest
        selected = select_platform(top_doc, os_name, architecture, variant)
        selected_digest = descriptor_digest(selected, "selected platform manifest")
        selected_size = descriptor_size(selected, "selected platform manifest")
        child = client.manifest(selected_digest)
        child_digest = verify_payload(child, selected_digest)
        if len(child.body) != selected_size:
            fail(f"selected platform manifest size mismatch: expected {selected_size}, received {len(child.body)}")
        manifest_payload = child
        manifest_digest = child_digest
        manifest_doc = load_json_bytes(child.body, "selected platform manifest")
    elif top_media in MANIFEST_MEDIA_TYPES or "layers" in top_doc:
        manifest_payload = top
        manifest_digest = top_digest
        manifest_doc = top_doc
    else:
        fail(f"registry returned an unsupported manifest media type: {top_media or '<blank>'}")

    descriptors = validate_manifest_document(manifest_doc)
    digest_hex = DIGEST_RE.fullmatch(manifest_digest).group(1)  # type: ignore[union-attr]
    layout = cache_root / digest_hex / "oci"
    if args.force and layout.exists():
        shutil.rmtree(layout)
    (layout / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n', encoding="utf-8")
    write_blob(layout, manifest_digest, manifest_payload.body)

    for descriptor in descriptors:
        digest = descriptor_digest(descriptor, "image descriptor")
        size = descriptor_size(descriptor, "image descriptor")
        client.blob(digest, digest_path(layout, digest), size)

    index = {
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": manifest_payload.media_type or str(manifest_doc.get("mediaType") or "application/vnd.oci.image.manifest.v1+json"),
                "digest": manifest_digest,
                "size": len(manifest_payload.body),
                "annotations": {"org.opencontainers.image.ref.name": "runtime"},
                "platform": {"os": os_name, "architecture": architecture, **({"variant": variant} if variant else {})},
            }
        ],
    }
    atomic_json(layout / "index.json", index)
    resolved = f"{reference.canonical_name}@{manifest_digest}"
    state = {
        "schema": "defenderos-oci-artifact-cache-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "requested_reference": reference.requested,
        "resolved_reference": resolved,
        "index_digest": index_digest,
        "manifest_digest": manifest_digest,
        "platform": f"{os_name}/{architecture}" + (f"/{variant}" if variant else ""),
        "registry": reference.registry,
        "repository": reference.repository,
        "oci_layout": str(layout),
        "manifest_media_type": manifest_payload.media_type,
        "layer_count": len(manifest_doc["layers"]),
    }
    atomic_json(state_path, state)
    validate_local_layout(layout, state, reference.requested)
    return state


def parse_platform(value: str) -> tuple[str, str, str]:
    parts = value.strip().lower().split("/")
    if len(parts) not in {2, 3} or not all(re.fullmatch(r"[a-z0-9._-]+", part) for part in parts):
        fail(f"invalid OCI platform: {value}")
    os_name, architecture = parts[0], parts[1]
    variant = parts[2] if len(parts) == 3 else ""
    if architecture == "x86_64":
        architecture = "amd64"
    return os_name, architecture, variant


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, help="OCI image reference")
    parser.add_argument("--cache-root", required=True, help="persistent blob/layout cache")
    parser.add_argument("--output-state", required=True, help="atomic state JSON output")
    parser.add_argument("--platform", default="linux/amd64", help="required target platform")
    parser.add_argument("--offline", action="store_true", help="validate and reuse only the local OCI cache")
    parser.add_argument("--force", action="store_true", help="replace the materialized OCI layout")
    parser.add_argument("--timeout", type=int, default=120, help="HTTP timeout in seconds")
    parser.add_argument("--retries", type=int, default=4, help="HTTP attempt count")
    parser.add_argument("--allow-http-localhost", action="store_true", help=argparse.SUPPRESS)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not 5 <= args.timeout <= 900:
        parser.error("--timeout must be between 5 and 900")
    if not 1 <= args.retries <= 8:
        parser.error("--retries must be between 1 and 8")
    try:
        state = acquire(args)
    except (AcquisitionError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"OCI acquisition failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(state, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
