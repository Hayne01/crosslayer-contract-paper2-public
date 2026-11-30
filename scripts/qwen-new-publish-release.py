from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


API = "https://api.github.com/repos/Hayne01/crosslayer-contract-paper2-public"
UPLOAD = "https://uploads.github.com/repos/Hayne01/crosslayer-contract-paper2-public"


def request_json(url: str, token: str, method: str = "GET", body: Any = None) -> tuple[int, dict[str, Any]]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", errors="replace")
        if exc.code == 404:
            return 404, {"message": payload}
        raise RuntimeError(f"GitHub API {method} {url} failed ({exc.code}): {payload}") from exc


def download(url: str, token: str) -> bytes:
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/octet-stream",
        },
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", required=True)
    parser.add_argument("--title", required=True)
    parser.add_argument("--body", required=True)
    parser.add_argument("--target-commit", required=True)
    parser.add_argument("--asset", action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    assets: list[tuple[str, Path, bytes]] = []
    for raw in args.asset:
        label, separator, path_text = raw.partition("=")
        if not separator:
            parser.error("--asset must be NAME=PATH")
        path = Path(path_text).resolve()
        if not path.is_file():
            parser.error(f"asset does not exist: {path}")
        payload = path.read_bytes()
        assets.append((label, path, payload))
    if len({name for name, _, _ in assets}) != len(assets):
        parser.error("asset names must be unique")
    body = args.body

    credential = subprocess.run(
        ["git", "credential", "fill"],
        input="protocol=https\nhost=github.com\n\n",
        text=True,
        capture_output=True,
        check=True,
    ).stdout
    fields = dict(line.split("=", 1) for line in credential.splitlines() if "=" in line)
    token = fields.get("password")
    if not token:
        raise RuntimeError("GitHub credential helper returned no password")

    status, release = request_json(f"{API}/releases/tags/{urllib.parse.quote(args.tag, safe='')}", token)
    if status == 404:
        _, release = request_json(
            f"{API}/releases",
            token,
            "POST",
            {
                "tag_name": args.tag,
                "target_commitish": args.target_commit,
                "name": args.title,
                "body": body,
                "draft": False,
                "prerelease": False,
            },
        )
    status, current_release = request_json(f"{API}/releases/{release['id']}", token)
    if current_release["tag_name"] != args.tag or current_release["draft"]:
        raise RuntimeError("existing release does not match the requested public tag")

    _, listed_assets = request_json(f"{API}/releases/{release['id']}/assets?per_page=100", token)
    existing = {asset["name"]: asset for asset in listed_assets}
    verified: list[dict[str, Any]] = []
    for name, path, payload in assets:
        expected_size = len(payload)
        expected_sha = digest(payload)
        asset = existing.get(name)
        if asset is not None:
            if asset["state"] != "uploaded" or asset["size"] != expected_size:
                raise RuntimeError(f"existing asset has unexpected state or size: {name}")
            actual = download(asset["url"], token)
            if len(actual) != expected_size or digest(actual) != expected_sha:
                raise RuntimeError(f"existing asset bytes differ; refusing overwrite: {name}")
        else:
            url = f"{UPLOAD}/releases/{release['id']}/assets?name={urllib.parse.quote(name, safe='')}"
            req = urllib.request.Request(
                url,
                data=payload,
                method="POST",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "Content-Type": "application/octet-stream",
                },
            )
            try:
                with urllib.request.urlopen(req) as response:
                    asset = json.load(response)
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace")
                raise RuntimeError(f"asset upload failed ({exc.code}) for {name}: {detail}") from exc
        actual = download(asset["url"], token)
        if len(actual) != expected_size or digest(actual) != expected_sha:
            raise RuntimeError(f"uploaded asset failed byte authentication: {name}")
        verified.append(
            {
                "name": name,
                "local_path": str(path),
                "bytes": expected_size,
                "sha256": expected_sha,
                "asset_id": asset["id"],
                "asset_state": asset["state"],
                "browser_download_url": asset["browser_download_url"],
                "download_byte_authentication": "pass",
            }
        )

    report = {
        "schema": "crosslayer-release-verification-v1",
        "release_id": release["id"],
        "tag": args.tag,
        "url": release["html_url"],
        "target_commit": args.target_commit,
        "assets": verified,
        "verification": "all requested release assets passed download byte authentication",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"release": release["html_url"], "output": str(args.output), "assets": len(verified)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
