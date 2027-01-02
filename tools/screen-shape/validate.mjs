// Standalone validator for derived screen shapes. Mirrors the runtime schema
// contract in shared/screen-shape.js so the public generator can reject bad
// artifacts before publishing them.

export const SCREEN_SHAPE_SCHEMA_VERSION = 1;
export const SCREEN_SHAPE_MAX_BYTES = 512 * 1024;
export const SCREEN_SHAPE_MAX_HEADERS = 64;
export const SCREEN_SHAPE_MAX_TOOLS = 256;
export const SCREEN_SHAPE_MAX_MESSAGES = 32;

const textEncoder = new TextEncoder();
const KNOWN_TOKENS = new Set(['date', 'workspace', 'session_id', 'project_id', 'trace_id', 'span_id', 'parent_span_id']);
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const TOOL_NAME_RE = /^[A-Za-z0-9_-]{1,128}$/;
const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const SHA_RE = /^[0-9a-f]{40}$/;
const SHAPE_ID_RE = /^ocshape_[0-9a-f]{16,64}$/;
const TAG_RE = /^v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const TOKEN_RE = /\{\{oc_([a-z_]+)\}\}/g;
const RESERVED_HEADER_NAMES = new Set([
  'host', 'content-length', 'connection', 'accept-encoding', 'accept', 'transfer-encoding',
  'te', 'trailer', 'upgrade', 'proxy-connection', 'keep-alive', 'expect',
]);
const BODY_KEYS = new Set([
  'model', 'messages', 'tools', 'tool_choice', 'stream', 'stream_options',
  'max_completion_tokens', 'max_tokens', 'temperature', 'top_p',
  'frequency_penalty', 'presence_penalty', 'seed', 'stop', 'store',
  'prompt_cache_key', 'prompt_cache_retention', 'prompt_cache_options',
  'reasoning_effort', 'verbosity', 'service_tier', 'parallel_tool_calls',
  'metadata', 'safety_identifier', 'tool_stream',
]);
const SHAPE_KEYS = new Set(['schemaVersion', 'shapeId', 'source', 'target', 'request', 'rewrite']);
const SOURCE_KEYS = new Set(['repo', 'tag', 'commit', 'license', 'generatedAt']);
const TARGET_KEYS = new Set(['model', 'provider', 'protocol']);
const REQUEST_KEYS = new Set(['method', 'host', 'path', 'headers', 'body']);
const REWRITE_PROFILE_SCHEMA_VERSION = 1;
const REWRITE_KEYS = new Set(['schemaVersion', 'system', 'session', 'title', 'compaction']);
const REWRITE_SYSTEM_KEYS = new Set(['dateMarker', 'workspaceMarker']);
const REWRITE_SESSION_KEYS = new Set([
  'headers', 'parentHeader', 'idPrefix', 'idTimestampHex', 'idSuffixLength',
]);
const REWRITE_TITLE_KEYS = new Set(['systemPrefix', 'userPrefixes', 'replySuffixes']);
const REWRITE_COMPACTION_KEYS = new Set(['formatMarker', 'promptMarkers', 'trailingMessages']);
const REWRITE_HEADER_TOKEN_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const REWRITE_ID_PREFIX_RE = /^[a-z0-9_]{1,16}$/;

const isObject = (value) => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const safeString = (value, max = 1_000_000) =>
  typeof value === 'string' && value.length <= max && !value.includes('\u0000');
const headerValue = (value, max = 8192) => safeString(value, max) && !/[\r\n]/.test(value);

function checkKnownKeys(obj, allowed, label, errors) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) errors.push(`${label}.${key} is not allowed`);
  }
}

function checkPlaceholders(value, label, errors) {
  if (typeof value !== 'string') return;
  for (const match of value.matchAll(TOKEN_RE)) {
    if (!KNOWN_TOKENS.has(match[1])) errors.push(`${label} uses unknown placeholder ${match[0]}`);
  }
}

function checkJsonValue(value, label, errors, depth = 0) {
  if (depth > 16) return errors.push(`${label} exceeds nesting limit`);
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) errors.push(`${label} must be a finite number`);
    return;
  }
  if (Array.isArray(value)) {
    if (value.length > 1024) errors.push(`${label} has too many entries`);
    for (let i = 0; i < value.length; i++) checkJsonValue(value[i], `${label}[${i}]`, errors, depth + 1);
    return;
  }
  if (!isObject(value)) return errors.push(`${label} must contain JSON values only`);
  const keys = Object.keys(value);
  if (keys.length > 256) errors.push(`${label} has too many keys`);
  for (const key of keys) {
    if (['__proto__', 'constructor', 'prototype'].includes(key)) {
      errors.push(`${label} contains a forbidden key`);
      continue;
    }
    checkJsonValue(value[key], `${label}.${key}`, errors, depth + 1);
  }
}

function validateHeaders(headers, errors) {
  if (!Array.isArray(headers) || headers.length === 0 || headers.length > SCREEN_SHAPE_MAX_HEADERS) {
    errors.push(`request.headers must contain 1..${SCREEN_SHAPE_MAX_HEADERS} entries`);
    return;
  }
  const seen = new Set();
  for (let i = 0; i < headers.length; i++) {
    const header = headers[i];
    const label = `request.headers[${i}]`;
    if (!isObject(header)) {
      errors.push(`${label} must be an object`);
      continue;
    }
    if (Object.keys(header).some((key) => key !== 'name' && key !== 'value')) {
      errors.push(`${label} has unexpected fields`);
    }
    if (typeof header.name !== 'string' || !HEADER_NAME_RE.test(header.name)) {
      errors.push(`${label}.name is invalid`);
      continue;
    }
    const name = header.name.toLowerCase();
    if (RESERVED_HEADER_NAMES.has(name)) errors.push(`${label}.name is transport-managed`);
    if (seen.has(name)) errors.push(`${label}.name is duplicated`);
    seen.add(name);
    if (!headerValue(header.value, 8192)) errors.push(`${label}.value is invalid`);
    else checkPlaceholders(header.value, `${label}.value`, errors);
  }
  const get = (name) => headers.find((item) => isObject(item) && String(item.name || '').toLowerCase() === name)?.value;
  if (get('authorization') !== 'Bearer public') errors.push('Authorization must be Bearer public');
  if (!/^application\/json(?:\s*;|$)/i.test(String(get('content-type') || ''))) {
    errors.push('Content-Type must be application/json');
  }
  if (!/^opencode\/[^/\s]+\/[^/\s]+\/cli$/.test(String(get('user-agent') || ''))) {
    errors.push('User-Agent must match official opencode/<channel>/<version>/cli');
  }
  const project = get('x-opencode-project');
  if (!seen.has('x-opencode-project')) {
    errors.push('x-opencode-project header is required');
  } else if (!/^[0-9a-f]{40}$/.test(String(project || '')) && project !== '{{oc_project_id}}') {
    errors.push('x-opencode-project must be a 40-hex project id or {{oc_project_id}}');
  }
  if (seen.has('b3') && !/^\{\{oc_trace_id\}\}-\{\{oc_span_id\}\}-1-\{\{oc_parent_span_id\}\}$/.test(String(get('b3')))) {
    errors.push('b3 must use trace/span/parent_span placeholders');
  }
  if (seen.has('traceparent') && !/^00-\{\{oc_trace_id\}\}-\{\{oc_span_id\}\}-01$/.test(String(get('traceparent')))) {
    errors.push('traceparent must use trace/span placeholders');
  }
}

function validateTool(tool, index, errors) {
  const label = `request.body.tools[${index}]`;
  if (!isObject(tool)) return errors.push(`${label} must be an object`);
  for (const key of Object.keys(tool)) {
    if (!['type', 'function', 'custom', 'cache_control'].includes(key)) errors.push(`${label}.${key} is not allowed`);
  }
  if (tool.cache_control !== undefined) {
    checkJsonValue(tool.cache_control, `${label}.cache_control`, errors);
  }
  if (tool.type === 'function') {
    if (!isObject(tool.function)) return errors.push(`${label}.function must be an object`);
    for (const key of Object.keys(tool.function)) {
      if (!['name', 'description', 'parameters', 'strict'].includes(key)) {
        errors.push(`${label}.function.${key} is not allowed`);
      }
    }
    if (typeof tool.function.name !== 'string' || !TOOL_NAME_RE.test(tool.function.name)) {
      errors.push(`${label}.function.name is invalid`);
    }
    if (!safeString(tool.function.description, 16384)) errors.push(`${label}.function.description is invalid`);
    if (!isObject(tool.function.parameters)) errors.push(`${label}.function.parameters must be an object`);
    if (tool.function.strict !== undefined && typeof tool.function.strict !== 'boolean') {
      errors.push(`${label}.function.strict must be boolean`);
    }
    if (tool.function.parameters !== undefined) {
      checkJsonValue(tool.function.parameters, `${label}.function.parameters`, errors);
      try {
        if (JSON.stringify(tool.function.parameters).length > 65536) errors.push(`${label}.function.parameters is too large`);
      } catch {
        errors.push(`${label}.function.parameters is not JSON serializable`);
      }
    }
    return;
  }
  if (tool.type === 'custom') {
    if (!isObject(tool.custom)) return errors.push(`${label}.custom must be an object`);
    if (typeof tool.custom.name !== 'string' || !TOOL_NAME_RE.test(tool.custom.name)) {
      errors.push(`${label}.custom.name is invalid`);
    }
    if (!safeString(tool.custom.description, 16384)) errors.push(`${label}.custom.description is invalid`);
    if (!isObject(tool.custom.format)) errors.push(`${label}.custom.format must be an object`);
    else checkJsonValue(tool.custom.format, `${label}.custom.format`, errors);
    return;
  }
  errors.push(`${label}.type must be function or custom`);
}

function validateBody(body, targetModel, errors) {
  if (!isObject(body)) return errors.push('request.body must be an object');
  checkKnownKeys(body, BODY_KEYS, 'request.body', errors);
  if (body.model !== targetModel) errors.push('request.body.model must match target.model');
  if (body.stream !== true) errors.push('request.body.stream must be true');
  if (!isObject(body.stream_options) || body.stream_options.include_usage !== true ||
      Object.keys(body.stream_options).some((key) => key !== 'include_usage')) {
    errors.push('request.body.stream_options.include_usage must be true');
  }
  if (!Array.isArray(body.messages) || body.messages.length < 2 || body.messages.length > SCREEN_SHAPE_MAX_MESSAGES) {
    errors.push(`request.body.messages must contain 2..${SCREEN_SHAPE_MAX_MESSAGES} messages`);
  } else {
    let systems = 0;
    let users = 0;
    for (let i = 0; i < body.messages.length; i++) {
      const message = body.messages[i];
      const label = `request.body.messages[${i}]`;
      if (!isObject(message)) {
        errors.push(`${label} must be an object`);
        continue;
      }
      for (const key of Object.keys(message)) {
        if (key !== 'role' && key !== 'content') errors.push(`${label}.${key} is not allowed`);
      }
      if (!['system', 'user'].includes(message.role)) errors.push(`${label}.role is invalid`);
      if (!safeString(message.content, 262144) || !message.content.trim()) errors.push(`${label}.content is invalid`);
      else checkPlaceholders(message.content, `${label}.content`, errors);
      if (message.role === 'system') systems++;
      if (message.role === 'user') users++;
    }
    if (!systems) errors.push('request.body.messages must include a system message');
    if (!users) errors.push('request.body.messages must include a user message');
  }
  if (!Array.isArray(body.tools) || body.tools.length === 0 || body.tools.length > SCREEN_SHAPE_MAX_TOOLS) {
    errors.push(`request.body.tools must contain 1..${SCREEN_SHAPE_MAX_TOOLS} tools`);
  } else {
    for (let i = 0; i < body.tools.length; i++) validateTool(body.tools[i], i, errors);
  }
  if (body.max_completion_tokens === undefined && body.max_tokens === undefined) {
    errors.push('request.body must set max_completion_tokens or max_tokens');
  }
  for (const key of ['max_completion_tokens', 'max_tokens']) {
    const value = body[key];
    if (value !== undefined && (!Number.isInteger(value) || value <= 0 || value > 1_000_000)) {
      errors.push(`request.body.${key} must be a positive integer`);
    }
  }
  for (const key of Object.keys(body)) {
    if (BODY_KEYS.has(key) && !['model', 'messages', 'tools', 'stream', 'stream_options',
      'max_completion_tokens', 'max_tokens'].includes(key)) {
      checkJsonValue(body[key], `request.body.${key}`, errors);
    }
  }
}

function isMarkerString(value, max) {
  return safeString(value, max) && value.length > 0 && !/[\r\n]/.test(value);
}

function validateMarkerList(value, label, errors, max = 512) {
  if (!Array.isArray(value) || value.length === 0 || value.length > 8) {
    errors.push(`${label} must contain 1..8 non-empty strings`);
    return;
  }
  for (let i = 0; i < value.length; i++) {
    if (!isMarkerString(value[i], max)) errors.push(`${label}[${i}] is invalid`);
  }
}

function validateRewriteProfile(rewrite, systemTemplate, errors) {
  if (!isObject(rewrite)) {
    errors.push('rewrite must be an object');
    return;
  }
  checkKnownKeys(rewrite, REWRITE_KEYS, 'rewrite', errors);
  if (rewrite.schemaVersion !== REWRITE_PROFILE_SCHEMA_VERSION) {
    errors.push(`rewrite.schemaVersion must be ${REWRITE_PROFILE_SCHEMA_VERSION}`);
  }
  if (!isObject(rewrite.system)) {
    errors.push('rewrite.system must be an object');
  } else {
    checkKnownKeys(rewrite.system, REWRITE_SYSTEM_KEYS, 'rewrite.system', errors);
    for (const key of ['dateMarker', 'workspaceMarker']) {
      if (!isMarkerString(rewrite.system[key], 64)) errors.push(`rewrite.system.${key} is invalid`);
    }
    if (isMarkerString(rewrite.system.dateMarker, 64) &&
        systemTemplate.indexOf(rewrite.system.dateMarker) <= 0) {
      errors.push('rewrite.system.dateMarker must appear in the request system prompt after its first character');
    }
    if (isMarkerString(rewrite.system.workspaceMarker, 64) &&
        !systemTemplate.includes(rewrite.system.workspaceMarker)) {
      errors.push('rewrite.system.workspaceMarker must appear in the request system prompt');
    }
  }
  if (!isObject(rewrite.session)) {
    errors.push('rewrite.session must be an object');
  } else {
    const session = rewrite.session;
    checkKnownKeys(session, REWRITE_SESSION_KEYS, 'rewrite.session', errors);
    if (!Array.isArray(session.headers) || session.headers.length === 0 || session.headers.length > 8) {
      errors.push('rewrite.session.headers must contain 1..8 lowercase header names');
    } else {
      const seen = new Set();
      for (let i = 0; i < session.headers.length; i++) {
        const name = session.headers[i];
        if (typeof name !== 'string' || !REWRITE_HEADER_TOKEN_RE.test(name)) {
          errors.push(`rewrite.session.headers[${i}] is invalid`);
        } else if (seen.has(name)) {
          errors.push(`rewrite.session.headers[${i}] is duplicated`);
        } else {
          seen.add(name);
        }
      }
    }
    if (typeof session.parentHeader !== 'string' || !REWRITE_HEADER_TOKEN_RE.test(session.parentHeader)) {
      errors.push('rewrite.session.parentHeader is invalid');
    } else if (Array.isArray(session.headers) && session.headers.includes(session.parentHeader)) {
      errors.push('rewrite.session.parentHeader must not also be listed in rewrite.session.headers');
    }
    if (typeof session.idPrefix !== 'string' || !REWRITE_ID_PREFIX_RE.test(session.idPrefix)) {
      errors.push('rewrite.session.idPrefix is invalid');
    }
    if (!Number.isInteger(session.idTimestampHex) || session.idTimestampHex < 1 || session.idTimestampHex > 32) {
      errors.push('rewrite.session.idTimestampHex must be an integer from 1 to 32');
    }
    if (!Number.isInteger(session.idSuffixLength) || session.idSuffixLength < 1 || session.idSuffixLength > 64) {
      errors.push('rewrite.session.idSuffixLength must be an integer from 1 to 64');
    }
  }
  if (!isObject(rewrite.title)) {
    errors.push('rewrite.title must be an object');
  } else {
    const title = rewrite.title;
    checkKnownKeys(title, REWRITE_TITLE_KEYS, 'rewrite.title', errors);
    if (!isMarkerString(title.systemPrefix, 512)) errors.push('rewrite.title.systemPrefix is invalid');
    validateMarkerList(title.userPrefixes, 'rewrite.title.userPrefixes', errors, 256);
    validateMarkerList(title.replySuffixes, 'rewrite.title.replySuffixes', errors, 256);
  }
  if (!isObject(rewrite.compaction)) {
    errors.push('rewrite.compaction must be an object');
  } else {
    const compaction = rewrite.compaction;
    checkKnownKeys(compaction, REWRITE_COMPACTION_KEYS, 'rewrite.compaction', errors);
    if (!isMarkerString(compaction.formatMarker, 256)) errors.push('rewrite.compaction.formatMarker is invalid');
    validateMarkerList(compaction.promptMarkers, 'rewrite.compaction.promptMarkers', errors, 512);
    if (!Number.isInteger(compaction.trailingMessages) || compaction.trailingMessages < 1 ||
        compaction.trailingMessages > 16) {
      errors.push('rewrite.compaction.trailingMessages must be an integer from 1 to 16');
    }
  }
}

function shapeSystemTemplate(shape) {
  const messages = Array.isArray(shape?.request?.body?.messages) ? shape.request.body.messages : [];
  const system = messages.find((message) => isObject(message) && message.role === 'system');
  return typeof system?.content === 'string' ? system.content : '';
}

export function validateScreenShape(shape) {
  const errors = [];
  if (!isObject(shape)) return { ok: false, errors: ['shape must be a JSON object'] };
  checkKnownKeys(shape, SHAPE_KEYS, 'shape', errors);
  if (shape.schemaVersion !== SCREEN_SHAPE_SCHEMA_VERSION) {
    errors.push(`schemaVersion must be ${SCREEN_SHAPE_SCHEMA_VERSION}`);
  }
  if (typeof shape.shapeId !== 'string' || !SHAPE_ID_RE.test(shape.shapeId)) errors.push('shapeId is invalid');

  if (!isObject(shape.source)) {
    errors.push('source must be an object');
  } else {
    checkKnownKeys(shape.source, SOURCE_KEYS, 'source', errors);
    if (shape.source.repo !== 'anomalyco/opencode') errors.push('source.repo must be anomalyco/opencode');
    if (typeof shape.source.tag !== 'string' || !TAG_RE.test(shape.source.tag)) errors.push('source.tag is invalid');
    if (typeof shape.source.commit !== 'string' || !SHA_RE.test(shape.source.commit)) {
      errors.push('source.commit must be a 40-hex commit');
    }
    if (shape.source.license !== 'MIT') errors.push('source.license must be MIT');
    if (shape.source.generatedAt !== undefined &&
        (typeof shape.source.generatedAt !== 'string' || Number.isNaN(Date.parse(shape.source.generatedAt)))) {
      errors.push('source.generatedAt must be an ISO timestamp');
    }
  }

  if (!isObject(shape.target)) {
    errors.push('target must be an object');
  } else {
    checkKnownKeys(shape.target, TARGET_KEYS, 'target', errors);
    if (typeof shape.target.model !== 'string' || !MODEL_RE.test(shape.target.model)) errors.push('target.model is invalid');
    if (typeof shape.target.provider !== 'string' || !shape.target.provider) errors.push('target.provider is required');
    if (shape.target.protocol !== 'openai-chat') errors.push('target.protocol must be openai-chat');
  }

  if (!isObject(shape.request)) {
    errors.push('request must be an object');
  } else {
    checkKnownKeys(shape.request, REQUEST_KEYS, 'request', errors);
    if (shape.request.method !== 'POST') errors.push('request.method must be POST');
    if (shape.request.host !== 'opencode.ai') errors.push('request.host must be opencode.ai');
    if (shape.request.path !== '/inference/openai/v1/chat/completions') {
      errors.push('request.path must be /inference/openai/v1/chat/completions');
    }
    validateHeaders(shape.request.headers, errors);
    validateBody(shape.request.body, shape.target?.model, errors);
  }
  if (shape.rewrite !== undefined) {
    validateRewriteProfile(shape.rewrite, shapeSystemTemplate(shape), errors);
  }

  const bytes = textEncoder.encode(JSON.stringify(shape)).length;
  if (bytes > SCREEN_SHAPE_MAX_BYTES) errors.push(`shape exceeds ${SCREEN_SHAPE_MAX_BYTES} bytes`);
  return errors.length ? { ok: false, errors } : { ok: true, errors: [] };
}
