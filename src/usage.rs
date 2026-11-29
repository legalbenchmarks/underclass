use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenCounts {
    pub input_tokens: i64,
    pub output_tokens: i64,
}

/// The wire dialect of an upstream response body, which decides how token counts and stream
/// outcomes are read out of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsageDialect {
    /// OpenAI Responses API: `response.completed` carries `usage`.
    Responses,
    /// OpenAI Chat Completions: `usage.prompt_tokens` / `usage.completion_tokens`.
    Chat,
    /// Anthropic Messages API: `message_start` carries input usage, `message_delta` output.
    Anthropic,
    /// Gemini API: each chunk carries the running `usageMetadata`; the last one is final.
    Gemini,
}

fn pair(value: &Value, input: &str, output: &str) -> Option<TokenCounts> {
    let input_tokens = value.get(input)?.as_i64()?;
    let output_tokens = value.get(output)?.as_i64()?;
    (input_tokens >= 0 && output_tokens >= 0).then_some(TokenCounts {
        input_tokens,
        output_tokens,
    })
}

pub fn usage_from_json(value: &Value, chat: bool) -> Option<TokenCounts> {
    let usage = value.get("usage")?;
    if chat {
        pair(usage, "prompt_tokens", "completion_tokens")
    } else {
        pair(usage, "input_tokens", "output_tokens")
    }
}

/// Reads token counts out of an upstream body in the given dialect.
pub fn usage_from_dialect(value: &Value, dialect: UsageDialect) -> Option<TokenCounts> {
    match dialect {
        UsageDialect::Chat => usage_from_json(value, true),
        UsageDialect::Responses => usage_from_json(value, false),
        UsageDialect::Anthropic => {
            let usage = value.get("usage")?;
            Some(TokenCounts {
                input_tokens: anthropic_input_tokens(usage)?,
                output_tokens: usage.get("output_tokens").and_then(Value::as_i64)?,
            })
        }
        UsageDialect::Gemini => gemini_counts(value),
    }
}

/// @cc [owner:ghuntley,label:accounting] gemini-usage-metadata
/// `gemini_counts` MUST read a Gemini body's `usageMetadata`: input is `promptTokenCount`
/// (which already includes cached tokens), output is `candidatesTokenCount` plus
/// `thoughtsTokenCount` (each absent one counts 0, but at least one must be present). Negative or
/// non-integer values, or no `promptTokenCount`, MUST yield None.
pub fn gemini_counts(value: &Value) -> Option<TokenCounts> {
    let usage = value.get("usageMetadata")?;
    let input_tokens = usage.get("promptTokenCount")?.as_i64()?;
    let candidates = usage.get("candidatesTokenCount").map(Value::as_i64);
    let thoughts = usage.get("thoughtsTokenCount").map(Value::as_i64);
    if candidates.is_none() && thoughts.is_none() {
        return None;
    }
    let candidates = candidates.unwrap_or(Some(0))?;
    let thoughts = thoughts.unwrap_or(Some(0))?;
    (input_tokens >= 0 && candidates >= 0 && thoughts >= 0).then_some(TokenCounts {
        input_tokens,
        output_tokens: candidates + thoughts,
    })
}

/// @cc [owner:ghuntley,label:accounting] gemini-terminal
/// `gemini_terminal` MUST read a Gemini response chunk or body: a `promptFeedback.blockReason`
/// is a failure `blocked_<reason>`; a candidate `finishReason` of `STOP` is completed,
/// `MAX_TOKENS` incomplete (`max_tokens`), and any other set reason a failure carrying it,
/// lowercased; with neither it returns None. Streamed and whole bodies MUST read the same way.
pub fn gemini_terminal(value: &Value) -> Option<(StreamOutcome, Option<String>)> {
    if let Some(reason) = value
        .get("promptFeedback")
        .and_then(|f| f.get("blockReason"))
        .and_then(Value::as_str)
        .filter(|r| *r != "BLOCK_REASON_UNSPECIFIED")
    {
        return Some((
            StreamOutcome::Failed,
            sanitize_code(&format!("blocked_{}", reason.to_ascii_lowercase())),
        ));
    }
    let candidates = value.get("candidates").and_then(Value::as_array)?;
    candidates.iter().find_map(|candidate| {
        match candidate.get("finishReason").and_then(Value::as_str) {
            None | Some("FINISH_REASON_UNSPECIFIED") => None,
            Some("STOP") => Some((StreamOutcome::Completed, None)),
            Some("MAX_TOKENS") => Some((StreamOutcome::Incomplete, Some("max_tokens".into()))),
            Some(other) => Some((StreamOutcome::Failed, sanitize_code(&other.to_ascii_lowercase()))),
        }
    })
}

/// The sanitized code of a Gemini (Google RPC) error object. Google reports a numeric `code` and
/// a `status` name; an unavailable model is reported as an overload, so the pool fails over.
pub fn gemini_error_code(error: &Value) -> Option<String> {
    let tos = error
        .get("details")
        .and_then(Value::as_array)
        .is_some_and(|details| {
            details
                .iter()
                .any(|d| d.get("reason").and_then(Value::as_str) == Some("TOS_VIOLATION"))
        });
    if tos {
        return Some("tos_violation".into());
    }
    let status = error.get("status").and_then(Value::as_str)?;
    if status.eq_ignore_ascii_case("UNAVAILABLE") {
        return Some("overloaded".into());
    }
    sanitize_code(&status.to_ascii_lowercase())
}

/// How an upstream response body ended, as observed by the proxy while passing it through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamOutcome {
    /// `response.completed`, chat `[DONE]`, or a successful non-stream body.
    Completed,
    /// `response.failed`, a stream `error` event, or an error object in the body.
    Failed,
    /// `response.incomplete`.
    Incomplete,
    /// Upstream closed the stream without a terminal event.
    Truncated,
    /// The upstream body errored mid-transfer.
    UpstreamError,
    /// The client went away before the stream ended.
    ClientClosed,
}

impl StreamOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Incomplete => "incomplete",
            Self::Truncated => "truncated",
            Self::UpstreamError => "upstream_error",
            Self::ClientClosed => "client_closed",
        }
    }
}

/// Why the proxy stopped reading an upstream body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamEnd {
    Eof,
    UpstreamError,
    Dropped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamReport {
    pub outcome: StreamOutcome,
    pub error_code: Option<String>,
    /// Whether any model output reached the client before the stream ended.
    pub saw_output: bool,
}

const MAX_CODE_LEN: usize = 64;

/// @cc [owner:ghuntley,label:security] error-code-sanitized
/// `sanitize_code` MUST return only ASCII alphanumerics, `_`, `-`, and `.`, at most 64 bytes, and
/// `None` when nothing remains; upstream error codes pass through it before they are logged or
/// stored, so free-form upstream `message` text can never reach logs or the database.
pub fn sanitize_code(raw: &str) -> Option<String> {
    let code: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(MAX_CODE_LEN)
        .collect();
    (!code.is_empty()).then_some(code)
}

/// Extracts `code`, falling back to `type`, from an upstream error object.
pub fn error_code(error: &Value) -> Option<String> {
    error
        .get("code")
        .and_then(Value::as_str)
        .or_else(|| error.get("type").and_then(Value::as_str))
        .and_then(sanitize_code)
}

/// @cc [owner:ghuntley,label:accounting] stream-error-event-code
/// For a Responses stream `error` event, `stream_error_code` MUST prefer a top-level `code`, then
/// the nested `error` object's `code`/`type`, and MUST fall back to the event's own `type` only
/// when neither carries one, so `{"type":"error","error":{"code":"server_is_overloaded"}}` is
/// recorded as `server_is_overloaded`, not `error`.
fn stream_error_code(event: &Value) -> Option<String> {
    event
        .get("code")
        .and_then(Value::as_str)
        .and_then(sanitize_code)
        .or_else(|| event.get("error").and_then(error_code))
        .or_else(|| error_code(event))
}

/// Whether an upstream error code means the model is out of serving capacity.
pub fn is_overload_code(code: &str) -> bool {
    let code = code.to_ascii_lowercase();
    code == "slow_down" || code.contains("overload") || code.contains("capacity")
}

/// @cc [owner:ghuntley,label:accounting] upstream-event-kind
/// `event_kind` MUST map an upstream error code to exactly one stats kind: `overloaded` for
/// capacity codes, `policy_blocked` for policy/safety refusals (e.g. `cyber_policy`),
/// `quota_exhausted` for usage-limit codes, and `upstream_failed` otherwise.
pub fn event_kind(code: Option<&str>) -> &'static str {
    let Some(code) = code else {
        return "upstream_failed";
    };
    let lower = code.to_ascii_lowercase();
    if is_overload_code(&lower) {
        "overloaded"
    } else if lower.contains("policy")
        || lower.contains("content_filter")
        || lower.contains("safety")
    {
        "policy_blocked"
    } else if lower.contains("usage_limit")
        || lower.contains("quota")
        || lower.contains("usage_not_included")
    {
        "quota_exhausted"
    } else {
        "upstream_failed"
    }
}

/// @cc [owner:ghuntley,label:accounting] anthropic-input-usage-total
/// `anthropic_input_tokens` MUST return the sum of `input_tokens`,
/// `cache_creation_input_tokens`, and `cache_read_input_tokens` from an Anthropic `usage`
/// object, and MUST return `None` when `input_tokens` is absent or not a non-negative integer.
pub fn anthropic_input_tokens(usage: &Value) -> Option<i64> {
    let base = usage.get("input_tokens").and_then(Value::as_i64)?;
    if base < 0 {
        return None;
    }
    let extra = ["cache_creation_input_tokens", "cache_read_input_tokens"]
        .iter()
        .map(|key| usage.get(*key).and_then(Value::as_i64).unwrap_or(0))
        .sum::<i64>();
    Some(base + extra)
}

/// @cc [owner:ghuntley,label:accounting] usage-tap-bounded
/// The tap MUST retain at most one megabyte of upstream data while scanning and MUST count only
/// non-negative upstream-reported token pairs; absent, malformed, or incomplete usage is unknown.
pub struct UsageTap {
    stream: bool,
    dialect: UsageDialect,
    buffer: Vec<u8>,
    event_data: Vec<u8>,
    event_name: Option<String>,
    overflow: bool,
    counts: Option<TokenCounts>,
    /// Anthropic reports input usage in `message_start` and output usage in `message_delta`,
    /// so the two halves are tracked separately until both are known.
    anthropic_input: Option<i64>,
    anthropic_output: Option<i64>,
    terminal: Option<(StreamOutcome, Option<String>)>,
    saw_output: bool,
    /// The upstream accepted the request, so it must not be replayed on another account.
    committed: bool,
    /// The last `usage` object a streamed body carried, for backends that report more than
    /// token counts there (such as the billing plan).
    usage: Option<Value>,
}

impl UsageTap {
    pub fn new(stream: bool, dialect: UsageDialect) -> Self {
        Self {
            stream,
            dialect,
            buffer: Vec::new(),
            event_data: Vec::new(),
            event_name: None,
            overflow: false,
            counts: None,
            anthropic_input: None,
            anthropic_output: None,
            terminal: None,
            saw_output: false,
            committed: false,
            usage: None,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if !self.stream {
            if self.overflow {
                return;
            }
            if self.buffer.len().saturating_add(chunk.len()) <= MAX_CAPTURE_BYTES {
                self.buffer.extend_from_slice(chunk);
            } else {
                self.overflow = true;
                self.buffer.clear();
            }
            return;
        }
        for &byte in chunk {
            if byte == b'\n' {
                let line = std::mem::take(&mut self.buffer);
                let line = line.strip_suffix(b"\r").unwrap_or(&line);
                if line.is_empty() {
                    self.finish_event();
                } else if !self.overflow && line.starts_with(b"event:") {
                    let name = line[6..].strip_prefix(b" ").unwrap_or(&line[6..]);
                    self.event_name = std::str::from_utf8(name)
                        .ok()
                        .filter(|name| name.len() <= MAX_CODE_LEN)
                        .map(str::to_string);
                } else if !self.overflow && line.starts_with(b"data:") {
                    let data = line[5..].strip_prefix(b" ").unwrap_or(&line[5..]);
                    let separator = usize::from(!self.event_data.is_empty());
                    if self
                        .event_data
                        .len()
                        .saturating_add(separator)
                        .saturating_add(data.len())
                        <= MAX_CAPTURE_BYTES
                    {
                        if separator != 0 {
                            self.event_data.push(b'\n');
                        }
                        self.event_data.extend_from_slice(data);
                    } else {
                        self.overflow = true;
                        self.event_data.clear();
                    }
                }
            } else if !self.overflow {
                if self.buffer.len().saturating_add(self.event_data.len()) < MAX_CAPTURE_BYTES {
                    self.buffer.push(byte);
                } else {
                    self.overflow = true;
                    self.buffer.clear();
                    self.buffer.push(b'!');
                }
            } else if self.buffer.is_empty() {
                self.buffer.push(b'!');
            }
        }
    }

    fn finish_event(&mut self) {
        let parsed = if self.overflow {
            None
        } else {
            serde_json::from_slice::<Value>(&self.event_data).ok()
        };
        match self.dialect {
            UsageDialect::Chat => self.finish_chat_event(parsed),
            UsageDialect::Responses => self.finish_responses_event(parsed),
            UsageDialect::Anthropic => self.finish_anthropic_event(parsed),
            UsageDialect::Gemini => self.finish_gemini_event(parsed),
        }
        self.event_data.clear();
        self.event_name = None;
        self.overflow = false;
    }

    fn finish_chat_event(&mut self, parsed: Option<Value>) {
        if let Some(value) = &parsed
            && let Some(counts) = usage_from_json(value, true)
        {
            self.counts = Some(counts);
            self.usage = value.get("usage").cloned();
        }
        if !self.overflow && self.event_data.trim_ascii() == b"[DONE]" {
            self.set_terminal(StreamOutcome::Completed, None);
        } else if let Some(value) = &parsed {
            if let Some(error) = value.get("error").filter(|e| !e.is_null()) {
                self.set_terminal(StreamOutcome::Failed, error_code(error));
            } else if value
                .get("choices")
                .and_then(Value::as_array)
                .is_some_and(|choices| !choices.is_empty())
            {
                self.saw_output = true;
            }
        }
    }

    fn finish_responses_event(&mut self, parsed: Option<Value>) {
        if let Some(value) = &parsed
            && value.get("type").and_then(Value::as_str) == Some("response.completed")
            && let Some(counts) = value
                .get("response")
                .and_then(|response| usage_from_json(response, false))
        {
            self.counts = Some(counts);
            self.usage = value
                .get("response")
                .and_then(|response| response.get("usage"))
                .cloned();
        }
        // The SSE `event:` name survives even when an oversized data payload was dropped.
        let kind = parsed
            .as_ref()
            .and_then(|v| v.get("type"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| self.event_name.clone());
        let response = parsed.as_ref().and_then(|v| v.get("response"));
        match kind.as_deref() {
            Some("response.completed") => self.set_terminal(StreamOutcome::Completed, None),
            Some("response.failed") => {
                let code = response.and_then(|r| r.get("error")).and_then(error_code);
                self.set_terminal(StreamOutcome::Failed, code);
            }
            Some("response.incomplete") => {
                let reason = response
                    .and_then(|r| r.get("incomplete_details"))
                    .and_then(|d| d.get("reason"))
                    .and_then(Value::as_str)
                    .and_then(sanitize_code);
                self.set_terminal(StreamOutcome::Incomplete, reason);
            }
            Some("error") => {
                let code = parsed.as_ref().and_then(stream_error_code);
                self.set_terminal(StreamOutcome::Failed, code);
            }
            Some(kind) if kind == "response.output_item.added" || kind.ends_with(".delta") => {
                self.saw_output = true;
            }
            _ => {}
        }
    }

    /// @cc [owner:ghuntley,label:accounting] anthropic-stream-events
    /// `finish_anthropic_event` MUST read input usage from `message_start`, output usage from
    /// `message_delta`, MUST treat `message_stop` as a completed stream, MUST treat an `error`
    /// event as a failure carrying the error's sanitized code, MUST treat `content_block_delta`
    /// as model output, and MUST map a `max_tokens` stop reason to an incomplete outcome.
    fn finish_anthropic_event(&mut self, parsed: Option<Value>) {
        let kind = parsed
            .as_ref()
            .and_then(|v| v.get("type"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| self.event_name.clone());
        match kind.as_deref() {
            Some("message_start") => {
                // The upstream accepted the request: from here the stream is not replayable.
                self.committed = true;
                if let Some(usage) = parsed
                    .as_ref()
                    .and_then(|v| v.get("message"))
                    .and_then(|m| m.get("usage"))
                    && let Some(input) = anthropic_input_tokens(usage)
                {
                    self.anthropic_input = Some(input);
                }
            }
            Some("message_delta") => {
                if let Some(usage) = parsed.as_ref().and_then(|v| v.get("usage"))
                    && let Some(output) = usage.get("output_tokens").and_then(Value::as_i64)
                    && output >= 0
                {
                    self.anthropic_output = Some(output);
                }
                if let Some(reason) = parsed
                    .as_ref()
                    .and_then(|v| v.get("delta"))
                    .and_then(|d| d.get("stop_reason"))
                    .and_then(Value::as_str)
                {
                    match reason {
                        "end_turn" | "stop_sequence" | "tool_use" => {}
                        "max_tokens" => {
                            self.set_terminal(StreamOutcome::Incomplete, Some("max_tokens".into()))
                        }
                        "refusal" => {
                            self.set_terminal(StreamOutcome::Failed, Some("refusal".into()))
                        }
                        other => {
                            if let Some(code) = sanitize_code(other) {
                                self.set_terminal(StreamOutcome::Incomplete, Some(code));
                            }
                        }
                    }
                }
            }
            Some("message_stop") => self.set_terminal(StreamOutcome::Completed, None),
            Some("error") => {
                let code = parsed
                    .as_ref()
                    .and_then(|v| v.get("error"))
                    .and_then(error_code)
                    .or_else(|| {
                        parsed
                            .as_ref()
                            .and_then(|v| v.get("type"))
                            .and_then(Value::as_str)
                            .and_then(sanitize_code)
                    });
                self.set_terminal(StreamOutcome::Failed, code);
            }
            Some("content_block_delta") => self.saw_output = true,
            _ => {}
        }
    }

    /// @cc [owner:ghuntley,label:accounting] gemini-stream-events
    /// `finish_gemini_event` MUST keep the latest `usageMetadata` counts, MUST treat a chunk with a
    /// candidate part as model output, MUST treat an `error` object as a failure with
    /// `gemini_error_code`, and MUST map a candidate's `finishReason`: `STOP` to completed,
    /// `MAX_TOKENS` to incomplete, any other reason (safety, recitation, malformed call) to a
    /// failure carrying that reason.
    fn finish_gemini_event(&mut self, parsed: Option<Value>) {
        let Some(value) = parsed else {
            return;
        };
        if let Some(error) = value.get("error").filter(|e| !e.is_null()) {
            self.set_terminal(StreamOutcome::Failed, gemini_error_code(error));
            return;
        }
        if let Some(counts) = gemini_counts(&value) {
            self.counts = Some(counts);
            self.usage = value.get("usageMetadata").cloned();
        }
        let candidates = value.get("candidates").and_then(Value::as_array);
        for candidate in candidates.into_iter().flatten() {
            if candidate
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(Value::as_array)
                .is_some_and(|parts| !parts.is_empty())
            {
                self.saw_output = true;
            }
        }
        if let Some((outcome, code)) = gemini_terminal(&value) {
            self.set_terminal(outcome, code);
        }
    }

    fn set_terminal(&mut self, outcome: StreamOutcome, code: Option<String>) {
        if self.terminal.is_none() {
            self.terminal = Some((outcome, code));
        }
    }

    /// @cc [owner:ghuntley,label:accounting] stream-outcome-classified
    /// `report` MUST prefer the first terminal event seen in the body (`response.completed`,
    /// `response.failed`, `response.incomplete`, stream `error`, chat `[DONE]`) over how the
    /// transfer ended; without one, a streamed body MUST be `truncated` on EOF, `upstream_error` on a
    /// transport error, and `client_closed` when dropped. The result MUST NOT depend on how the body
    /// was split into chunks.
    pub fn report(&self, end: StreamEnd) -> StreamReport {
        let (outcome, error_code) = if let Some((outcome, code)) = &self.terminal {
            (*outcome, code.clone())
        } else {
            match end {
                StreamEnd::Eof if !self.stream => {
                    let body = (!self.overflow)
                        .then(|| serde_json::from_slice::<Value>(&self.buffer).ok())
                        .flatten();
                    let error = body
                        .as_ref()
                        .and_then(|v| v.get("error").filter(|e| !e.is_null()).cloned());
                    let gemini = (self.dialect == UsageDialect::Gemini && error.is_none())
                        .then(|| body.as_ref().and_then(gemini_terminal))
                        .flatten();
                    match error {
                        None if gemini.is_some() => gemini.unwrap_or((StreamOutcome::Completed, None)),
                        Some(error) if self.dialect == UsageDialect::Gemini => {
                            (StreamOutcome::Failed, gemini_error_code(&error))
                        }
                        Some(error) => (StreamOutcome::Failed, error_code(&error)),
                        None => (StreamOutcome::Completed, None),
                    }
                }
                StreamEnd::Eof => (StreamOutcome::Truncated, None),
                StreamEnd::UpstreamError => (StreamOutcome::UpstreamError, None),
                StreamEnd::Dropped => (StreamOutcome::ClientClosed, None),
            }
        };
        StreamReport {
            outcome,
            error_code,
            saw_output: self.saw_output,
        }
    }

    /// Whether the body has shown model output, reached a terminal event, or the upstream has
    /// accepted the request.
    pub fn decided(&self) -> bool {
        self.saw_output || self.terminal.is_some() || self.committed
    }

    /// @cc [owner:ghuntley,label:accounting] tap-failure-code
    /// `failure_code` MUST return the code of a failure the body has completely reported so far:
    /// for a stream, its first terminal event when that is a failure; for a whole body, only when
    /// `whole_body` is set, the failure `report` would give it at its end if it parses now.
    pub fn failure_code(&self, whole_body: bool) -> Option<String> {
        if self.stream {
            return match &self.terminal {
                Some((StreamOutcome::Failed, Some(code))) => Some(code.clone()),
                _ => None,
            };
        }
        if !whole_body || self.overflow || self.buffer.is_empty() {
            return None;
        }
        let body = serde_json::from_slice::<Value>(&self.buffer).ok()?;
        if let Some(error) = body.get("error").filter(|e| !e.is_null()) {
            return if self.dialect == UsageDialect::Gemini {
                gemini_error_code(error)
            } else {
                error_code(error)
            };
        }
        if self.dialect != UsageDialect::Gemini {
            return None;
        }
        match gemini_terminal(&body) {
            Some((StreamOutcome::Failed, code)) => code,
            _ => None,
        }
    }

    /// The sanitized code of a failure the body reported before any output, if any.
    pub fn failure_before_output(&self) -> Option<&str> {
        match &self.terminal {
            Some((StreamOutcome::Failed, Some(code))) if !self.saw_output => Some(code),
            _ => None,
        }
    }

    /// @cc [owner:ghuntley,label:proxy] overload-before-output
    /// `overload_before_output` MUST return the sanitized code only when the first terminal event
    /// is `failed` with a capacity code (`is_overload_code`) and no output event preceded it;
    /// otherwise, including for policy or quota codes, it MUST return `None`.
    pub fn overload_before_output(&self) -> Option<&str> {
        match &self.terminal {
            Some((StreamOutcome::Failed, Some(code)))
                if !self.saw_output && is_overload_code(code) =>
            {
                Some(code)
            }
            _ => None,
        }
    }

    /// @cc [owner:ghuntley,label:accounting] usage-object-captured
    /// `usage_object` MUST return the `usage` object of a non-stream body, or the last one a
    /// streamed chat chunk or `response.completed` event carried; None when the body was
    /// oversized or carried none.
    pub fn usage_object(&self) -> Option<Value> {
        if self.stream {
            return self.usage.clone();
        }
        if self.overflow {
            return None;
        }
        serde_json::from_slice::<Value>(&self.buffer)
            .ok()?
            .get("usage")
            .filter(|u| u.is_object())
            .cloned()
    }

    pub fn counts(&self) -> Option<TokenCounts> {
        if self.stream {
            match self.dialect {
                UsageDialect::Anthropic => Some(TokenCounts {
                    input_tokens: self.anthropic_input?,
                    output_tokens: self.anthropic_output?,
                }),
                _ => self.counts,
            }
        } else if self.overflow {
            None
        } else {
            let value = serde_json::from_slice::<Value>(&self.buffer).ok()?;
            match self.dialect {
                UsageDialect::Anthropic => {
                    let usage = value.get("usage")?;
                    Some(TokenCounts {
                        input_tokens: anthropic_input_tokens(usage)?,
                        output_tokens: usage.get("output_tokens").and_then(Value::as_i64)?,
                    })
                }
                UsageDialect::Gemini => gemini_counts(&value),
                _ => usage_from_json(&value, self.dialect == UsageDialect::Chat),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gemini_blocks_and_finish_reasons_read_the_same_in_both_modes() {
        let blocked = br#"{"promptFeedback": {"blockReason": "SAFETY"}}"#;
        let mut stream = UsageTap::new(true, UsageDialect::Gemini);
        stream.feed(b"data: ");
        stream.feed(blocked);
        stream.feed(b"\n\n");
        let streamed = stream.report(StreamEnd::Eof);
        let mut body = UsageTap::new(false, UsageDialect::Gemini);
        body.feed(blocked);
        let whole = body.report(StreamEnd::Eof);
        assert_eq!(streamed.outcome, StreamOutcome::Failed);
        assert_eq!(streamed.error_code.as_deref(), Some("blocked_safety"));
        assert_eq!(whole.outcome, streamed.outcome);
        assert_eq!(whole.error_code, streamed.error_code);
        let mut safety = UsageTap::new(false, UsageDialect::Gemini);
        safety.feed(br#"{"candidates": [{"finishReason": "SAFETY"}]}"#);
        let report = safety.report(StreamEnd::Eof);
        assert_eq!(report.outcome, StreamOutcome::Failed);
        assert_eq!(report.error_code.as_deref(), Some("safety"));
        let mut ok = UsageTap::new(false, UsageDialect::Gemini);
        ok.feed(br#"{"candidates": [{"content": {"parts": [{"text": "x"}]}, "finishReason": "STOP"}]}"#);
        assert_eq!(ok.report(StreamEnd::Eof).outcome, StreamOutcome::Completed);
    }

    #[test]
    fn gemini_in_band_errors_are_classified() {
        let tos = serde_json::json!({"code": 403, "status": "PERMISSION_DENIED", "details": [
            {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "TOS_VIOLATION"}
        ]});
        assert_eq!(gemini_error_code(&tos).as_deref(), Some("tos_violation"));
        let busy = serde_json::json!({"code": 503, "status": "UNAVAILABLE"});
        assert_eq!(gemini_error_code(&busy).as_deref(), Some("overloaded"));
        let mut tap = UsageTap::new(true, UsageDialect::Gemini);
        tap.feed(b"data: {\"error\": {\"code\": 403, \"status\": \"PERMISSION_DENIED\", \"details\": [{\"reason\": \"TOS_VIOLATION\"}]}}\n\n");
        assert_eq!(tap.failure_before_output(), Some("tos_violation"));
        assert!(tap.decided());
        assert_eq!(tap.overload_before_output(), None);
    }

    #[test]
    fn usage_object_is_captured_from_stream_and_body() {
        let mut tap = UsageTap::new(true, UsageDialect::Chat);
        tap.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n");
        assert_eq!(tap.usage_object(), None);
        tap.feed(b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"opencode\":{\"billing_source\":\"go\"}}}\n\ndata: [DONE]\n\n");
        let usage = tap.usage_object().unwrap();
        assert_eq!(usage["opencode"]["billing_source"], "go");
        let mut body = UsageTap::new(false, UsageDialect::Chat);
        body.feed(br#"{"usage":{"prompt_tokens":1,"completion_tokens":1,"opencode":{"billing_source":"go-plus"}}}"#);
        assert_eq!(
            body.usage_object().unwrap()["opencode"]["billing_source"],
            "go-plus"
        );
        let mut none = UsageTap::new(false, UsageDialect::Chat);
        none.feed(br#"{"choices":[]}"#);
        assert_eq!(none.usage_object(), None);
    }

    #[test]
    fn responses_stream_across_chunks() {
        let mut tap = UsageTap::new(true, UsageDialect::Responses);
        tap.feed(b"event: response.completed\r\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":12,");
        tap.feed(b"\"output_tokens\":4}}}\r\n\r\n");
        assert_eq!(
            tap.counts(),
            Some(TokenCounts {
                input_tokens: 12,
                output_tokens: 4
            })
        );
    }

    #[test]
    fn chat_ignores_null_and_negative_usage() {
        let mut tap = UsageTap::new(true, UsageDialect::Chat);
        tap.feed(b"data: {\"usage\":null}\n\ndata: {\"usage\":{\"prompt_tokens\":-1,\"completion_tokens\":2}}\n\n");
        assert_eq!(tap.counts(), None);
        tap.feed(b"data: {\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2}}\n\n");
        assert_eq!(
            tap.counts(),
            Some(TokenCounts {
                input_tokens: 5,
                output_tokens: 2
            })
        );
    }

    #[test]
    fn incomplete_stream_is_unknown() {
        let mut tap = UsageTap::new(true, UsageDialect::Responses);
        tap.feed(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n");
        assert_eq!(tap.counts(), None);
    }

    #[test]
    fn overloaded_failure_before_output() {
        let mut tap = UsageTap::new(true, UsageDialect::Responses);
        tap.feed(b"event: response.created\ndata: {\"type\":\"response.created\"}\n\n");
        tap.feed(b"event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"server_is_overloaded\",\"message\":\"Selected model is at capacity.\"}}}\n\n");
        assert_eq!(
            tap.report(StreamEnd::Eof),
            StreamReport {
                outcome: StreamOutcome::Failed,
                error_code: Some("server_is_overloaded".into()),
                saw_output: false
            }
        );
    }

    #[test]
    fn stream_error_event_uses_nested_code() {
        let mut tap = UsageTap::new(true, UsageDialect::Responses);
        tap.feed(b"event: response.created\ndata: {\"type\":\"response.created\"}\n\n");
        assert!(!tap.decided());
        tap.feed(b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"service_unavailable_error\",\"code\":\"server_is_overloaded\",\"message\":\"Selected model is at capacity.\"}}\n\n");
        assert!(tap.decided());
        assert_eq!(tap.overload_before_output(), Some("server_is_overloaded"));
        assert_eq!(
            tap.report(StreamEnd::Eof).error_code.as_deref(),
            Some("server_is_overloaded")
        );

        let mut flat = UsageTap::new(true, UsageDialect::Responses);
        flat.feed(b"data: {\"type\":\"error\",\"code\":\"slow_down\"}\n\n");
        assert_eq!(
            flat.report(StreamEnd::Eof).error_code.as_deref(),
            Some("slow_down")
        );

        let mut bare = UsageTap::new(true, UsageDialect::Responses);
        bare.feed(b"data: {\"type\":\"error\",\"message\":\"x\"}\n\n");
        assert_eq!(
            bare.report(StreamEnd::Eof).error_code.as_deref(),
            Some("error")
        );
        assert_eq!(bare.overload_before_output(), None);
    }

    #[test]
    fn overload_after_output_or_policy_is_not_retryable() {
        let mut tap = UsageTap::new(true, UsageDialect::Responses);
        tap.feed(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n");
        assert!(tap.decided());
        tap.feed(b"data: {\"type\":\"error\",\"error\":{\"code\":\"server_is_overloaded\"}}\n\n");
        assert_eq!(tap.overload_before_output(), None);

        let mut policy = UsageTap::new(true, UsageDialect::Responses);
        policy.feed(b"data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"cyber_policy\"}}}\n\n");
        assert_eq!(policy.overload_before_output(), None);
    }

    #[test]
    fn failure_after_output_records_saw_output() {
        let mut tap = UsageTap::new(true, UsageDialect::Responses);
        tap.feed(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n");
        tap.feed(b"data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"type\":\"server_error\"}}}\n\n");
        let report = tap.report(StreamEnd::Dropped);
        assert_eq!(report.outcome, StreamOutcome::Failed);
        assert_eq!(report.error_code.as_deref(), Some("server_error"));
        assert!(report.saw_output);
    }

    #[test]
    fn incomplete_reports_reason() {
        let mut tap = UsageTap::new(true, UsageDialect::Responses);
        tap.feed(b"data: {\"type\":\"response.incomplete\",\"response\":{\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n");
        let report = tap.report(StreamEnd::Eof);
        assert_eq!(report.outcome, StreamOutcome::Incomplete);
        assert_eq!(report.error_code.as_deref(), Some("max_output_tokens"));
    }

    #[test]
    fn missing_terminal_event_depends_on_how_stream_ended() {
        let mut tap = UsageTap::new(true, UsageDialect::Responses);
        tap.feed(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}\n\n");
        assert_eq!(tap.report(StreamEnd::Eof).outcome, StreamOutcome::Truncated);
        assert_eq!(
            tap.report(StreamEnd::UpstreamError).outcome,
            StreamOutcome::UpstreamError
        );
        assert_eq!(
            tap.report(StreamEnd::Dropped).outcome,
            StreamOutcome::ClientClosed
        );
    }

    #[test]
    fn chat_done_and_chat_error() {
        let mut tap = UsageTap::new(true, UsageDialect::Chat);
        tap.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n");
        let report = tap.report(StreamEnd::Eof);
        assert_eq!(
            (report.outcome, report.saw_output),
            (StreamOutcome::Completed, true)
        );
        let mut tap = UsageTap::new(true, UsageDialect::Chat);
        tap.feed(b"data: {\"error\":{\"code\":\"model_overloaded\",\"message\":\"busy\"}}\n\n");
        assert_eq!(
            tap.report(StreamEnd::Eof).error_code.as_deref(),
            Some("model_overloaded")
        );
    }

    #[test]
    fn oversized_terminal_event_still_classified_by_event_name() {
        let mut tap = UsageTap::new(true, UsageDialect::Responses);
        tap.feed(b"event: response.completed\ndata: ");
        tap.feed(&vec![b'x'; MAX_CAPTURE_BYTES + 10]);
        tap.feed(b"\n\n");
        assert_eq!(tap.report(StreamEnd::Eof).outcome, StreamOutcome::Completed);
    }

    #[test]
    fn non_stream_bodies() {
        let mut tap = UsageTap::new(false, UsageDialect::Responses);
        tap.feed(b"{\"usage\":{\"input_tokens\":1,\"output_tokens\":2}}");
        assert_eq!(tap.report(StreamEnd::Eof).outcome, StreamOutcome::Completed);
        let mut tap = UsageTap::new(false, UsageDialect::Responses);
        tap.feed(b"{\"error\":{\"code\":\"server_is_overloaded\"}}");
        assert_eq!(
            tap.report(StreamEnd::Eof).error_code.as_deref(),
            Some("server_is_overloaded")
        );
    }

    #[test]
    fn codes_are_sanitized() {
        assert_eq!(
            sanitize_code("Selected model is at capacity."),
            Some("Selectedmodelisatcapacity.".into())
        );
        assert_eq!(sanitize_code("  "), None);
        assert_eq!(sanitize_code(&"a".repeat(100)).unwrap().len(), 64);
        assert!(is_overload_code("server_is_overloaded"));
        assert!(is_overload_code("server_overloaded"));
        assert!(is_overload_code("slow_down"));
        assert!(!is_overload_code("rate_limit_exceeded"));
        assert_eq!(event_kind(Some("server_is_overloaded")), "overloaded");
        assert_eq!(event_kind(Some("cyber_policy")), "policy_blocked");
        assert_eq!(event_kind(Some("usage_limit_reached")), "quota_exhausted");
        assert_eq!(event_kind(Some("server_error")), "upstream_failed");
        assert_eq!(event_kind(None), "upstream_failed");
    }

    #[test]
    fn oversized_json_does_not_parse_trailing_bytes_as_usage() {
        let mut tap = UsageTap::new(false, UsageDialect::Responses);
        tap.feed(&vec![b'x'; MAX_CAPTURE_BYTES + 1]);
        tap.feed(b"{\"usage\":{\"input_tokens\":1,\"output_tokens\":2}}");
        assert_eq!(tap.counts(), None);
    }

    #[test]
    fn anthropic_stream_joins_input_and_output_usage() {
        let mut tap = UsageTap::new(true, UsageDialect::Anthropic);
        tap.feed(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":38,\"cache_creation_input_tokens\":2,\"cache_read_input_tokens\":10,\"output_tokens\":0}}}\n\n");
        tap.feed(b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n");
        tap.feed(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":13}}\n\n");
        tap.feed(b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
        assert_eq!(
            tap.counts(),
            Some(TokenCounts {
                input_tokens: 50,
                output_tokens: 13
            })
        );
        let report = tap.report(StreamEnd::Eof);
        assert_eq!(report.outcome, StreamOutcome::Completed);
        assert!(report.saw_output);
    }

    #[test]
    fn anthropic_overload_before_output_is_retryable() {
        let mut tap = UsageTap::new(true, UsageDialect::Anthropic);
        tap.feed(b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n");
        assert_eq!(tap.overload_before_output(), Some("overloaded_error"));
        assert_eq!(
            tap.report(StreamEnd::Eof).error_code.as_deref(),
            Some("overloaded_error")
        );
    }

    #[test]
    fn anthropic_max_tokens_is_incomplete() {
        let mut tap = UsageTap::new(true, UsageDialect::Anthropic);
        tap.feed(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":5}}\n\n");
        let report = tap.report(StreamEnd::Eof);
        assert_eq!(report.outcome, StreamOutcome::Incomplete);
        assert_eq!(report.error_code.as_deref(), Some("max_tokens"));
    }

    #[test]
    fn anthropic_non_stream_body_reports_usage() {
        let mut tap = UsageTap::new(false, UsageDialect::Anthropic);
        tap.feed(b"{\"type\":\"message\",\"usage\":{\"input_tokens\":38,\"output_tokens\":13}}");
        assert_eq!(
            tap.counts(),
            Some(TokenCounts {
                input_tokens: 38,
                output_tokens: 13
            })
        );
        assert_eq!(tap.report(StreamEnd::Eof).outcome, StreamOutcome::Completed);
    }
}
