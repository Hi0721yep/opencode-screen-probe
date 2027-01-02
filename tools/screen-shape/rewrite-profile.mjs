// Derive the semantic rewrite profile embedded in a screen shape from the
// official binary's own captured requests. The profile records the
// version-sensitive anchors the gateway needs to recognize helper requests
// (session titles, compaction) and canonical requests (system prompt markers,
// session header/id shape) without hardcoding them in the Worker runtime.

export const REWRITE_PROFILE_SCHEMA_VERSION = 1;

export const DEFAULT_TITLE_USER_PREFIXES = [
  'Here is the first message of the conversation:',
  'Here is the conversation so far:',
];
export const DEFAULT_TITLE_REPLY_SUFFIXES = [
  'Reply with only the title.',
  'Reply with only a different title.',
];
export const DEFAULT_PARENT_SESSION_HEADER = 'x-opencode-parent-session-id';
export const DEFAULT_SESSION_ID_TIMESTAMP_HEX = 12;
export const DEFAULT_SESSION_ID_SUFFIX_LENGTH = 14;
export const DEFAULT_COMPACTION_TRAILING_MESSAGES = 4;

const SESSION_ID_RE = /^ses_[0-9a-f]{12}[0-9A-Za-z]{14}$/;

function messageText(content) {
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  let text = '';
  for (const part of content) {
    if (!part || typeof part !== 'object') continue;
    if (typeof part.text === 'string') text += `\n${part.text}`;
    else if (typeof part.content === 'string') text += `\n${part.content}`;
  }
  return text;
}

function lastUserText(body) {
  const messages = Array.isArray(body?.messages) ? body.messages : [];
  for (let i = messages.length - 1; i >= 0; i--) {
    if (messages[i]?.role === 'user') return messageText(messages[i].content);
  }
  return '';
}

function firstLine(text) {
  for (const line of String(text).split('\n')) {
    const trimmed = line.trim();
    if (trimmed) return trimmed;
  }
  return '';
}

function lastLine(text) {
  const lines = String(text).split('\n');
  for (let i = lines.length - 1; i >= 0; i--) {
    const trimmed = lines[i].trim();
    if (trimmed) return trimmed;
  }
  return '';
}

function unique(values) {
  const out = [];
  for (const value of values) {
    if (typeof value === 'string' && value && !out.includes(value)) out.push(value);
  }
  return out;
}

export function deriveSystemMarkers(systemTemplate) {
  if (typeof systemTemplate !== 'string' || !systemTemplate) {
    throw new Error('system template is required to derive rewrite markers');
  }
  const lines = systemTemplate.split('\n');
  let dateMarker = null;
  let workspaceMarker = null;
  for (const line of lines) {
    if (dateMarker === null && line.includes('{{oc_date}}')) {
      const index = line.indexOf('{{oc_date}}');
      const prefix = line.slice(0, index);
      if (prefix.trim()) dateMarker = prefix;
    }
    if (line.includes('{{oc_workspace}}')) {
      const index = line.indexOf('{{oc_workspace}}');
      const prefix = line.slice(0, index).trim();
      if (/directory:\s*$/i.test(prefix)) {
        workspaceMarker = prefix;
        break;
      }
    }
  }
  if (!dateMarker) throw new Error('unable to derive date marker from system template');
  if (!workspaceMarker) throw new Error('unable to derive workspace marker from system template');
  return { dateMarker, workspaceMarker };
}

export function deriveSessionContract(rawHeaders) {
  if (!Array.isArray(rawHeaders)) throw new Error('captured headers are required');
  const headers = [];
  let sessionValue = null;
  for (const pair of rawHeaders) {
    if (!Array.isArray(pair) || pair.length < 2) continue;
    const name = String(pair[0]).toLowerCase();
    const value = String(pair[1]);
    if (!SESSION_ID_RE.test(value)) continue;
    if (!sessionValue) sessionValue = value;
    if (!headers.includes(name) && name !== DEFAULT_PARENT_SESSION_HEADER) headers.push(name);
  }
  if (!sessionValue) throw new Error('captured request has no official session id header');
  if (headers.length < 4) {
    throw new Error(`captured request exposed only ${headers.length} session id headers: ${headers.join(', ')}`);
  }
  const prefixMatch = /^([a-z0-9]+_)/.exec(sessionValue);
  if (!prefixMatch) throw new Error(`unexpected official session id format: ${sessionValue}`);
  return {
    headers,
    parentHeader: DEFAULT_PARENT_SESSION_HEADER,
    idPrefix: prefixMatch[1],
    idTimestampHex: DEFAULT_SESSION_ID_TIMESTAMP_HEX,
    idSuffixLength: DEFAULT_SESSION_ID_SUFFIX_LENGTH,
  };
}

export function deriveTitleContract(titleRequest) {
  const body = titleRequest?.body ?? titleRequest;
  const messages = Array.isArray(body?.messages) ? body.messages : [];
  if (messages.length !== 2 || messages[0]?.role !== 'system' || messages[1]?.role !== 'user') {
    throw new Error('unexpected official title helper message layout');
  }
  if (Array.isArray(body.tools) && body.tools.length > 0) {
    throw new Error('official title helper unexpectedly declared tools');
  }
  const systemPrefix = firstLine(messageText(messages[0].content));
  const userText = messageText(messages[1].content);
  const userPrefix = firstLine(userText);
  const replySuffix = lastLine(userText);
  if (!systemPrefix || !userPrefix || !replySuffix) {
    throw new Error('unable to derive title helper markers from capture');
  }
  return {
    systemPrefix,
    userPrefixes: unique([userPrefix, ...DEFAULT_TITLE_USER_PREFIXES]),
    replySuffixes: unique([replySuffix, ...DEFAULT_TITLE_REPLY_SUFFIXES]),
  };
}

export function deriveCompactionContract(initialRequest, updateRequest) {
  const initialBody = initialRequest?.body ?? initialRequest;
  const updateBody = updateRequest?.body ?? updateRequest;
  const initialText = lastUserText(initialBody);
  const updateText = lastUserText(updateBody);
  const formatMatch = /(You MUST use this format[^(\n]*)/.exec(initialText);
  if (!formatMatch) throw new Error('unable to derive compaction format marker');
  const formatMarker = formatMatch[1].trim();
  if (!initialText.includes(formatMarker) || !updateText.includes(formatMarker)) {
    throw new Error('compaction format marker is missing from captured compaction prompts');
  }
  const initialMarker = firstLine(initialText);
  const updateMarker = firstLine(updateText);
  if (!initialMarker || !updateMarker) throw new Error('unable to derive compaction prompt markers');
  const promptMarkers = unique([initialMarker, updateMarker]);
  return {
    formatMarker,
    promptMarkers,
    trailingMessages: DEFAULT_COMPACTION_TRAILING_MESSAGES,
  };
}

export function buildRewriteProfile({
  systemTemplate,
  rawHeaders,
  titleRequest,
  compactionInitialRequest,
  compactionUpdateRequest,
}) {
  return {
    schemaVersion: REWRITE_PROFILE_SCHEMA_VERSION,
    system: deriveSystemMarkers(systemTemplate),
    session: deriveSessionContract(rawHeaders),
    title: deriveTitleContract(titleRequest),
    compaction: deriveCompactionContract(compactionInitialRequest, compactionUpdateRequest),
  };
}
