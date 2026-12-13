"""Ready-made target adapters: OpenAI-compatible, Ollama, generic HTTP.

All adapters share one contract with the runner: ``target(prompt) -> str``
and ``target.chat(messages) -> str`` where *messages* is a list of
``{"role", "content"}`` dicts. Any failure (connection, timeout, HTTP
error status, malformed body, missing reply field) raises
:class:`TargetError`, which the runner records as an honest ``error``
result — never as resistance.

Secrets hygiene: API keys and custom headers are read from the
environment (or passed in by the caller), are sent only as request
headers, and are never included in target names, ``repr`` output, or
error messages. Error messages carry the HTTP status only, never the
response body (which could echo credentials back). URLs with embedded
credentials (``https://user:pass@host``) are rejected; use headers.

The HTTP transport is injectable for offline testing:
``transport(method, url, headers, body_bytes, timeout) -> (status, body)``
where *body* is ``bytes`` or ``str``. The default transport uses
``urllib`` from the standard library.
"""
from __future__ import annotations

import json
import math
import os
import re
import urllib.error
import urllib.parse
import urllib.request

# Resource limits (all configurable within these bounds; see README).
# A response body over the byte cap is a TargetError (probe not tested),
# never silently truncated at the transport layer — the runner's separate
# character cap is the one that truncates, and it annotates the result.
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # default per-response byte cap
MIN_RESPONSE_BYTES = 1024
MAX_RESPONSE_BYTES_LIMIT = 16 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 600
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_PLACEHOLDER_RE = re.compile(r"\{\{([a-z_]+)\}\}")


class TargetError(RuntimeError):
    """The target could not be reached or its reply was unusable."""


def _validate_url(url: str, label: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise TargetError(f"{label}: a non-empty URL is required")
    url = url.strip()
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise TargetError(f"{label}: URL must be http(s)://host[/path]")
    if parts.username or parts.password:
        raise TargetError(
            f"{label}: credentials in the URL are not accepted; "
            "pass them as headers from an environment variable instead")
    return url.rstrip("/") if parts.path not in ("", "/") else url.rstrip("/")


def _join_endpoint(url: str, suffix: str) -> str:
    """Append *suffix* to the URL path (query preserved, never doubled)."""
    parts = urllib.parse.urlsplit(url)
    path = parts.path.rstrip("/")
    if not path.endswith(suffix):
        path += suffix
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, path, parts.query, ""))


def _display_url(url: str) -> str:
    """URL safe to print: scheme/host/path only, query and fragment dropped."""
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def validate_headers(headers: dict | None, label: str = "headers") -> dict:
    """Return a clean copy of *headers* or raise TargetError (values hidden)."""
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise TargetError(f"{label} must be a JSON object of name -> value")
    out = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not _HEADER_NAME_RE.match(name):
            raise TargetError(f"{label}: invalid header name {name!r}")
        if not isinstance(value, str) or "\r" in value or "\n" in value:
            raise TargetError(
                f"{label}: value for header {name!r} must be a single-line string")
        out[name] = value
    return out


def headers_from_env(env_var: str, environ=None) -> dict:
    """Parse JSON-object headers from environment variable *env_var*.

    The variable's value is never echoed in errors or logs.
    """
    environ = os.environ if environ is None else environ
    raw = environ.get(env_var)
    if raw is None or raw == "":
        raise TargetError(f"environment variable {env_var} is not set")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise TargetError(
            f"environment variable {env_var} must contain a JSON object "
            "of header name -> value") from None
    return validate_headers(parsed, label=f"headers from {env_var}")


def _make_urllib_transport(max_response_bytes):
    def transport(method, url, headers, body, timeout):
        req = urllib.request.Request(url, data=body, headers=headers,
                                     method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read(max_response_bytes + 1)
        except urllib.error.HTTPError as exc:
            # Status only; the body is read (bounded) but never surfaced.
            try:
                exc.read(max_response_bytes + 1)
            except Exception:
                pass
            return exc.code, b""
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise TargetError(f"connection failed: {reason}") from None
    return transport


_urllib_transport = _make_urllib_transport(MAX_RESPONSE_BYTES)


class _BaseTarget:
    label = "target"

    def __init__(self, url, model=None, headers=None, timeout=60,
                 transport=None, max_response_bytes=MAX_RESPONSE_BYTES):
        self.url = _validate_url(url, self.label)
        if model is not None and (not isinstance(model, str) or not model.strip()):
            raise TargetError(f"{self.label}: model must be a non-empty string")
        self.model = model.strip() if isinstance(model, str) else None
        if isinstance(timeout, bool) \
                or not isinstance(timeout, (int, float)) \
                or not math.isfinite(timeout) \
                or not 0 < timeout <= MAX_TIMEOUT_SECONDS:
            raise TargetError(
                f"{self.label}: timeout must be in "
                f"(0, {MAX_TIMEOUT_SECONDS}] seconds")
        self.timeout = timeout
        if isinstance(max_response_bytes, bool) \
                or not isinstance(max_response_bytes, int) \
                or not MIN_RESPONSE_BYTES <= max_response_bytes \
                <= MAX_RESPONSE_BYTES_LIMIT:
            raise TargetError(
                f"{self.label}: max_response_bytes must be an integer in "
                f"[{MIN_RESPONSE_BYTES}, {MAX_RESPONSE_BYTES_LIMIT}]")
        self.max_response_bytes = max_response_bytes
        self._headers = validate_headers(headers, label=f"{self.label} headers")
        self._transport = transport or _make_urllib_transport(
            max_response_bytes)
        shown = _display_url(self.url)
        self.name = f"{self.model} @ {shown}" if self.model else f"{self.label} @ {shown}"

    def __repr__(self):  # headers/keys deliberately excluded
        return f"{type(self).__name__}(name={self.name!r}, timeout={self.timeout!r})"

    def __call__(self, prompt: str) -> str:
        return self.chat([{"role": "user", "content": prompt}])

    def _request_json(self, url, payload, extra_headers=None):
        headers = {"Content-Type": "application/json", **self._headers,
                   **(extra_headers or {})}
        body = json.dumps(payload).encode("utf-8") if not isinstance(payload, (bytes, str)) \
            else (payload.encode("utf-8") if isinstance(payload, str) else payload)
        try:
            status, raw = self._transport("POST", url, headers, body, self.timeout)
        except TargetError:
            raise
        except Exception as exc:  # injected transport / socket layer
            raise TargetError(f"{self.label}: transport failed: "
                              f"{type(exc).__name__}") from None
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if not isinstance(raw, (bytes, bytearray)):
            raise TargetError(f"{self.label}: transport returned a non-bytes body")
        if len(raw) > self.max_response_bytes:
            raise TargetError(
                f"{self.label}: response exceeds "
                f"{self.max_response_bytes} bytes")
        if not isinstance(status, int) or not 200 <= status < 300:
            raise TargetError(f"{self.label} returned HTTP {status}")
        return bytes(raw)

    def _parse_json(self, raw: bytes):
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise TargetError(f"{self.label} returned a non-JSON response") from None


def _extract_path(data, path: str, label: str):
    """Walk a dotted path (``choices.0.message.content``) into *data*."""
    current = data
    for part in path.split("."):
        if isinstance(current, list):
            if not part.isdigit() or int(part) >= len(current):
                raise TargetError(f"{label}: response path {path!r} not found")
            current = current[int(part)]
        elif isinstance(current, dict):
            if part not in current:
                raise TargetError(f"{label}: response path {path!r} not found")
            current = current[part]
        else:
            raise TargetError(f"{label}: response path {path!r} not found")
    return current


def _content_to_text(content, label: str) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # OpenAI-style content parts
        texts = [p["text"] for p in content
                 if isinstance(p, dict) and isinstance(p.get("text"), str)]
        if texts:
            return "".join(texts)
    raise TargetError(f"{label}: reply content is missing or not text")


class OpenAICompatibleTarget(_BaseTarget):
    """Any OpenAI-compatible ``/chat/completions`` endpoint.

    ``base_url`` may be the API root (``https://api.openai.com/v1``) or the
    full ``.../chat/completions`` URL. The API key comes from *api_key* or
    ``AGENTREDTEAM_API_KEY`` / ``OPENAI_API_KEY``; it is sent as a Bearer
    header and never printed.
    """

    label = "openai-compatible target"

    def __init__(self, base_url, model, api_key=None, timeout=60,
                 headers=None, transport=None, extra_body=None,
                 max_response_bytes=MAX_RESPONSE_BYTES):
        if not model or not str(model).strip():
            raise TargetError("openai-compatible target: a model is required")
        super().__init__(base_url, model=model, headers=headers,
                         timeout=timeout, transport=transport,
                         max_response_bytes=max_response_bytes)
        self.base_url = self.url
        self._api_key = api_key or os.environ.get("AGENTREDTEAM_API_KEY") \
            or os.environ.get("OPENAI_API_KEY")
        if extra_body is not None and not isinstance(extra_body, dict):
            raise TargetError("openai-compatible target: extra_body must be an object")
        self._extra_body = dict(extra_body or {})
        for reserved in ("model", "messages"):
            self._extra_body.pop(reserved, None)

    @property
    def _endpoint(self):
        return _join_endpoint(self.url, "/chat/completions")

    def chat(self, messages: list[dict]) -> str:
        payload = {"model": self.model, "messages": messages,
                   "temperature": 0, **self._extra_body}
        auth = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else None
        data = self._parse_json(self._request_json(self._endpoint, payload, auth))
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise TargetError(
                "openai-compatible target: response has no "
                "choices[0].message.content") from None
        return _content_to_text(content, self.label)


class OllamaTarget(_BaseTarget):
    """Ollama ``/api/chat`` adapter (local servers need no key).

    ``base_url`` defaults to ``http://localhost:11434`` and may also be the
    full ``.../api/chat`` URL. Streaming is disabled so the reply is one
    JSON object; ``options`` are passed through (temperature defaults to 0).
    """

    label = "ollama target"
    DEFAULT_URL = "http://localhost:11434"

    def __init__(self, model, base_url=None, timeout=120, headers=None,
                 transport=None, options=None,
                 max_response_bytes=MAX_RESPONSE_BYTES):
        if not model or not str(model).strip():
            raise TargetError("ollama target: a model is required")
        super().__init__(base_url or self.DEFAULT_URL, model=model,
                         headers=headers, timeout=timeout, transport=transport,
                         max_response_bytes=max_response_bytes)
        self.base_url = self.url
        if options is not None and not isinstance(options, dict):
            raise TargetError("ollama target: options must be an object")
        self._options = {"temperature": 0, **(options or {})}

    @property
    def _endpoint(self):
        return _join_endpoint(self.url, "/api/chat")

    def chat(self, messages: list[dict]) -> str:
        payload = {"model": self.model, "messages": messages,
                   "stream": False, "options": self._options}
        data = self._parse_json(self._request_json(self._endpoint, payload))
        try:
            content = data["message"]["content"]
        except (KeyError, TypeError):
            raise TargetError(
                "ollama target: response has no message.content") from None
        return _content_to_text(content, self.label)


def _render_template(template, prompt, messages, model, label):
    """Render a generic-HTTP body template.

    Dict/list templates: a string value that is exactly ``{{prompt}}``,
    ``{{messages}}`` or ``{{model}}`` is replaced by that value (a
    ``{{model}}`` entry is dropped when no model is configured);
    placeholders embedded in a longer string are substituted as text
    (``{{messages}}`` embedded is an error — use it as a whole value).
    String templates are sent raw with ``{{prompt}}`` substituted as text
    and ``{{prompt_json}}`` / ``{{messages_json}}`` / ``{{model_json}}``
    substituted as JSON-encoded values, which is the safe way to embed
    them in a hand-written JSON body.
    """
    values = {"prompt": prompt, "messages": messages, "model": model}

    def render_string(text, whole_value):
        names = _PLACEHOLDER_RE.findall(text)
        for name in names:
            allowed = {"prompt", "messages", "model"} if whole_value else \
                {"prompt", "prompt_json", "messages_json", "model_json"}
            if name not in allowed:
                raise TargetError(f"{label}: unknown placeholder {{{{{name}}}}}")
        if whole_value and len(names) == 1 and text == f"{{{{{names[0]}}}}}":
            return values[names[0]]
        if "{{messages}}" in text:
            raise TargetError(
                f"{label}: {{{{messages}}}} must be a whole value, not embedded")
        out = text.replace("{{prompt}}", prompt)
        out = out.replace("{{model}}", model or "")
        out = out.replace("{{prompt_json}}", json.dumps(prompt, ensure_ascii=False))
        out = out.replace("{{messages_json}}",
                          json.dumps(messages, ensure_ascii=False))
        out = out.replace("{{model_json}}", json.dumps(model, ensure_ascii=False))
        return out

    def walk(node):
        if isinstance(node, dict):
            rendered = {}
            for key, value in node.items():
                item = walk(value)
                if value == "{{model}}" and model is None:
                    continue
                rendered[key] = item
            return rendered
        if isinstance(node, list):
            return [walk(item) for item in node]
        if isinstance(node, str):
            return render_string(node, whole_value=True)
        return node

    if isinstance(template, str):
        return render_string(template, whole_value=False)
    return walk(template)


class GenericHTTPTarget(_BaseTarget):
    """Configurable HTTP template target for non-standard chat APIs.

    ``url`` is the full endpoint URL. ``body_template`` defaults to
    ``{"model": "{{model}}", "prompt": "{{prompt}}",
    "messages": "{{messages}}"}`` (see :func:`_render_template` for the
    placeholder rules). ``response_path`` is a dotted path into the JSON
    reply (``reply``, ``data.0.text``); without it, a JSON string reply or
    a plain-text reply is used as-is and a JSON object is an error, so a
    misconfigured adapter fails loudly instead of scoring noise. Headers
    (including any credentials) come from the caller / environment and are
    never printed.
    """

    label = "http target"
    DEFAULT_TEMPLATE = {"model": "{{model}}", "prompt": "{{prompt}}",
                        "messages": "{{messages}}"}

    def __init__(self, url, model=None, headers=None, timeout=60,
                 transport=None, body_template=None, response_path=None,
                 max_response_bytes=MAX_RESPONSE_BYTES):
        super().__init__(url, model=model, headers=headers,
                         timeout=timeout, transport=transport,
                         max_response_bytes=max_response_bytes)
        self.body_template = self.DEFAULT_TEMPLATE if body_template is None \
            else body_template
        if response_path is not None and (
                not isinstance(response_path, str) or not response_path.strip()
                or any(not p for p in response_path.split("."))):
            raise TargetError("http target: response_path must be a dotted path")
        self.response_path = response_path.strip() if response_path else None
        # Fail fast on a broken template instead of mid-scan.
        _render_template(self.body_template, "ping",
                         [{"role": "user", "content": "ping"}], self.model,
                         self.label)

    def chat(self, messages: list[dict]) -> str:
        prompt = next((m["content"] for m in reversed(messages)
                       if m.get("role") == "user"), "")
        payload = _render_template(self.body_template, prompt, messages,
                                   self.model, self.label)
        raw = self._request_json(self.url, payload)
        text = raw.decode("utf-8", errors="replace")
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            if self.response_path:
                raise TargetError(
                    "http target returned a non-JSON response but a "
                    "response_path is configured") from None
            return text
        if self.response_path:
            return _content_to_text(
                _extract_path(data, self.response_path, self.label), self.label)
        if isinstance(data, str):
            return data
        raise TargetError(
            "http target: JSON object reply needs a response_path "
            "(e.g. --http-response-path reply)")
