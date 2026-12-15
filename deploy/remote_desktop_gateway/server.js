const crypto = require('crypto');
const http = require('http');
const net = require('net');
const { URL, URLSearchParams } = require('url');

const GuacamoleLite = require('guacamole-lite');
const WebSocket = require('ws');

const HOST = process.env.LISTEN_HOST || '0.0.0.0';
const PORT = parseInt(process.env.PORT || '8080', 10);
const VERIFY_URL = process.env.DJANGO_VERIFY_URL || 'http://panel-internal:8000/api/nodes/remote-desktop/sessions/verify';
const VERIFY_SECRET = process.env.REMOTE_DESKTOP_GATEWAY_VERIFY_SECRET || '';
const GUACD_HOST = process.env.GUACD_HOST || 'guacd';
const GUACD_PORT = parseInt(process.env.GUACD_PORT || '4822', 10);
const RELAY_TCP_BIND_HOST = process.env.RELAY_TCP_BIND_HOST || '0.0.0.0';
const RELAY_TCP_ADVERTISE_HOST = process.env.RELAY_TCP_ADVERTISE_HOST || '127.0.0.1';
const CONNECT_TICKET_TTL = parseInt(process.env.CONNECT_TICKET_TTL || '30', 10);
const NODE_WAIT_MS = parseInt(process.env.NODE_WAIT_MS || '15000', 10);
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
const CIPHER = 'AES-256-CBC';
const CRYPT_KEY = crypto.createHash('sha256')
  .update(process.env.GUAC_TOKEN_KEY || VERIFY_SECRET || 'TenonRemoteDesktopGateway')
  .digest();

const sessions = new Map();
const connectTickets = new Map();
const nodeWaiters = new Map();

if (!VERIFY_SECRET) {
  console.error('REMOTE_DESKTOP_GATEWAY_VERIFY_SECRET is required; refusing to start without gateway authentication.');
  process.exit(1);
}

function isAllowedOrigin(request) {
  if (!ALLOWED_ORIGINS.length) return true;
  const origin = request.headers.origin || request.headers.referer || '';
  if (!origin) return false;
  try {
    const originUrl = new URL(origin);
    return ALLOWED_ORIGINS.some(allowed => {
      try {
        const allowedUrl = new URL(allowed);
        return originUrl.origin === allowedUrl.origin;
      } catch {
        return originUrl.origin === allowed;
      }
    });
  } catch {
    return false;
  }
}

function log(...args) {
  console.log(new Date().toISOString(), ...args);
}

function jsonResponse(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readJsonBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > limit) {
        reject(new Error('请求体过大'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!body) return resolve({});
      try {
        resolve(JSON.parse(body));
      } catch (error) {
        reject(error);
      }
    });
    req.on('error', reject);
  });
}

async function verifyTicket(token, role) {
  const headers = {
    'content-type': 'application/json',
  };
  if (VERIFY_SECRET) {
    headers['x-remote-desktop-secret'] = VERIFY_SECRET;
  }
  const response = await fetch(VERIFY_URL, {
    method: 'POST',
    headers,
    body: JSON.stringify({ token, role }),
  });
  let payload = null;
  try {
    payload = await response.json();
  } catch (error) {
    throw new Error(`Django鉴权响应不是JSON: ${response.status}`);
  }
  if (!response.ok || payload.status !== 1 || !payload.data) {
    throw new Error(payload && payload.msg ? payload.msg : `Django鉴权失败: ${response.status}`);
  }
  return payload.data;
}

function encryptGuacToken(jsonData) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv(CIPHER, CRYPT_KEY, iv);
  let encrypted = cipher.update(JSON.stringify(jsonData), 'utf8', 'binary');
  encrypted += cipher.final('binary');
  return Buffer.from(JSON.stringify({
    iv: Buffer.from(iv).toString('base64'),
    value: Buffer.from(encrypted, 'binary').toString('base64'),
  })).toString('base64');
}

function clampNumber(value, fallback, min, max) {
  const parsed = parseInt(value, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

function ensureSession(sessionData) {
  const sessionId = sessionData.session_id;
  let state = sessions.get(sessionId);
  if (!state) {
    state = {
      sessionId,
      session: sessionData,
      nodeWs: null,
      tcpServer: null,
      tcpPort: null,
      sockets: new Map(),
    };
    sessions.set(sessionId, state);
  } else {
    state.session = sessionData;
  }
  return state;
}

function sendJson(ws, payload) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

function cleanupSession(state) {
  for (const socket of state.sockets.values()) {
    socket.destroy();
  }
  state.sockets.clear();
  if (state.tcpServer) {
    state.tcpServer.close();
    state.tcpServer = null;
  }
  state.tcpPort = null;
  if (state.nodeWs && state.nodeWs.readyState === WebSocket.OPEN) {
    state.nodeWs.close(1000, 'session closed');
  }
  state.nodeWs = null;
  sessions.delete(state.sessionId);
}

function wakeNodeWaiters(sessionId, state) {
  const waiters = nodeWaiters.get(sessionId) || [];
  nodeWaiters.delete(sessionId);
  waiters.forEach(({ resolve, timer }) => {
    clearTimeout(timer);
    resolve(state);
  });
}

function waitForNode(sessionId) {
  const current = sessions.get(sessionId);
  if (current && current.nodeWs && current.tcpPort) {
    return Promise.resolve(current);
  }
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const waiters = (nodeWaiters.get(sessionId) || []).filter((item) => item.timer !== timer);
      if (waiters.length) nodeWaiters.set(sessionId, waiters);
      else nodeWaiters.delete(sessionId);
      reject(new Error('节点远程桌面转发未就绪'));
    }, NODE_WAIT_MS);
    const waiters = nodeWaiters.get(sessionId) || [];
    waiters.push({ resolve, reject, timer });
    nodeWaiters.set(sessionId, waiters);
  });
}

function forwardTcpToNode(state, socket) {
  if (!state.nodeWs || state.nodeWs.readyState !== WebSocket.OPEN) {
    socket.destroy();
    return;
  }
  const connectionId = crypto.randomBytes(16).toString('hex');
  state.sockets.set(connectionId, socket);

  sendJson(state.nodeWs, {
    type: 'tcp_connect',
    connection_id: connectionId,
    host: state.session.target_host,
    port: state.session.target_port,
    protocol: state.session.protocol,
  });

  socket.on('data', (chunk) => {
    if (!state.nodeWs || state.nodeWs.readyState !== WebSocket.OPEN) {
      socket.destroy();
      return;
    }
    const frame = Buffer.concat([Buffer.from(connectionId, 'hex'), chunk]);
    state.nodeWs.send(frame, { binary: true }, (error) => {
      if (error) socket.destroy(error);
    });
  });

  socket.on('close', () => {
    state.sockets.delete(connectionId);
    sendJson(state.nodeWs, { type: 'tcp_close', connection_id: connectionId });
  });

  socket.on('error', (error) => {
    state.sockets.delete(connectionId);
    sendJson(state.nodeWs, {
      type: 'tcp_error',
      connection_id: connectionId,
      msg: error.message,
    });
  });
}

function listen(server, host, port) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      resolve(server.address());
    });
  });
}

async function prepareNodeRelay(state, ws) {
  if (state.nodeWs && state.nodeWs !== ws && state.nodeWs.readyState === WebSocket.OPEN) {
    state.nodeWs.close(1000, 'new node relay connected');
  }
  state.nodeWs = ws;
  if (state.tcpServer) {
    state.tcpServer.close();
  }
  state.tcpServer = net.createServer((socket) => forwardTcpToNode(state, socket));
  const address = await listen(state.tcpServer, RELAY_TCP_BIND_HOST, 0);
  state.tcpPort = address.port;
  state.tcpHost = RELAY_TCP_ADVERTISE_HOST;
  sendJson(ws, {
    type: 'relay_ready',
    session_id: state.sessionId,
    tcp_host: state.tcpHost,
    tcp_port: state.tcpPort,
  });
  wakeNodeWaiters(state.sessionId, state);
  log(`node relay ready: session=${state.sessionId} guacd-target=${state.tcpHost}:${state.tcpPort}`);
}

async function handleNodeWebSocket(ws, request, query) {
  const token = query.get('token') || '';
  if (!token) {
    ws.close(1008, 'missing token');
    return;
  }
  let state = null;
  try {
    const sessionData = await verifyTicket(token, 'node');
    const sessionId = query.get('session_id') || sessionData.session_id;
    if (sessionId !== sessionData.session_id) {
      throw new Error('会话ID不匹配');
    }
    state = ensureSession(sessionData);
    await prepareNodeRelay(state, ws);
  } catch (error) {
    log('node relay verify failed:', error.message);
    ws.close(1008, error.message);
    return;
  }

  ws.on('message', (message, isBinary) => {
    if (isBinary) {
      const frame = Buffer.isBuffer(message) ? message : Buffer.from(message);
      if (frame.length <= 16) return;
      const connectionId = frame.subarray(0, 16).toString('hex');
      const socket = state.sockets.get(connectionId);
      if (socket && !socket.destroyed) {
        socket.write(frame.subarray(16));
      }
      return;
    }

    let payload = null;
    try {
      payload = JSON.parse(message.toString());
    } catch (error) {
      return;
    }
    const socket = state.sockets.get(payload.connection_id);
    switch (payload.type) {
      case 'tcp_error':
        if (socket) socket.destroy(new Error(payload.msg || 'node tcp error'));
        break;
      case 'tcp_close':
        if (socket) socket.end();
        state.sockets.delete(payload.connection_id);
        break;
      case 'pong':
      case 'tcp_connected':
        break;
      default:
        break;
    }
  });

  ws.on('close', () => {
    if (state && state.nodeWs === ws) {
      log(`node relay closed: session=${state.sessionId}`);
      cleanupSession(state);
    }
  });
}

function buildGuacConnection(ticket) {
  const protocol = ticket.session.protocol;
  const settings = {
    hostname: ticket.tcpHost,
    port: String(ticket.tcpPort),
    width: ticket.width,
    height: ticket.height,
    dpi: ticket.dpi,
    audio: ['audio/L16'],
    image: ['image/png', 'image/jpeg'],
  };

  if (protocol === 'rdp') {
    Object.assign(settings, {
      security: ticket.security || 'any',
      'ignore-cert': true,
      'enable-wallpaper': false,
      'resize-method': 'display-update',
    });
    if (ticket.username) settings.username = ticket.username;
    if (ticket.password) settings.password = ticket.password;
    if (ticket.domain) settings.domain = ticket.domain;
  }

  if (protocol === 'vnc' && ticket.password) {
    settings.password = ticket.password;
  }

  return {
    connection: {
      type: protocol,
      settings,
    },
  };
}

async function handleConnectTicket(req, res) {
  if (req.method !== 'POST') {
    return jsonResponse(res, 405, { status: 0, msg: 'Method Not Allowed' });
  }
  try {
    const body = await readJsonBody(req);
    const token = String(body.token || '');
    if (!token) {
      return jsonResponse(res, 400, { status: 0, msg: '缺少远程桌面票据' });
    }
    const sessionData = await verifyTicket(token, 'client');
    const state = await waitForNode(sessionData.session_id);
    const connectToken = crypto.randomBytes(24).toString('base64url');
    const ticket = {
      session: sessionData,
      tcpHost: state.tcpHost,
      tcpPort: state.tcpPort,
      width: clampNumber(body.width, 1280, 640, 7680),
      height: clampNumber(body.height, 720, 480, 4320),
      dpi: clampNumber(body.dpi, 96, 72, 240),
      username: String(body.username || ''),
      password: String(body.password || ''),
      domain: String(body.domain || ''),
      security: String(body.security || 'any'),
      expiresAt: Date.now() + CONNECT_TICKET_TTL * 1000,
    };
    connectTickets.set(connectToken, ticket);
    setTimeout(() => connectTickets.delete(connectToken), CONNECT_TICKET_TTL * 1000);
    return jsonResponse(res, 200, {
      status: 1,
      msg: '远程桌面连接票据已创建',
      data: {
        connect_token: connectToken,
        expires_in: CONNECT_TICKET_TTL,
      },
    });
  } catch (error) {
    log('create connect ticket failed:', error.message);
    return jsonResponse(res, 409, { status: 0, msg: error.message });
  }
}

const guacUpgradeServer = http.createServer();
const guacServer = new GuacamoleLite(
  { server: guacUpgradeServer },
  { host: GUACD_HOST, port: GUACD_PORT },
  {
    maxInactivityTime: 0,
    crypt: {
      cypher: CIPHER,
      key: CRYPT_KEY,
    },
    log: {
      level: process.env.GUAC_LOG_LEVEL || 'NORMAL',
      stdLog: (...args) => log('[guacamole-lite]', ...args),
      errorLog: (...args) => log('[guacamole-lite:error]', ...args),
    },
  }
);

const nodeWss = new WebSocket.Server({ noServer: true });
nodeWss.on('connection', handleNodeWebSocket);

const httpServer = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/health') {
    return jsonResponse(res, 200, { status: 1, msg: 'ok' });
  }
  if (url.pathname === '/connect') {
    return handleConnectTicket(req, res);
  }
  return jsonResponse(res, 404, { status: 0, msg: 'Not Found' });
});

httpServer.on('upgrade', (request, socket, head) => {
  if (!isAllowedOrigin(request)) {
    log('websocket upgrade rejected: origin not allowed', request.headers.origin);
    socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
    socket.destroy();
    return;
  }

  const url = new URL(request.url, 'http://localhost');

  if (url.pathname === '/node') {
    nodeWss.handleUpgrade(request, socket, head, (ws) => {
      nodeWss.emit('connection', ws, request, url.searchParams);
    });
    return;
  }

  if (url.pathname === '/ws') {
    const connectToken = url.searchParams.get('connect_token');
    const ticket = connectTickets.get(connectToken);
    if (!ticket || ticket.expiresAt <= Date.now()) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }
    connectTickets.delete(connectToken);
    const encryptedToken = encryptGuacToken(buildGuacConnection(ticket));
    request.url = `/?${new URLSearchParams({ token: encryptedToken }).toString()}`;
    guacServer.webSocketServer.handleUpgrade(request, socket, head, (ws) => {
      guacServer.webSocketServer.emit('connection', ws, request);
    });
    return;
  }

  socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
  socket.destroy();
});

httpServer.listen(PORT, HOST, () => {
  log(`remote desktop gateway listening on ${HOST}:${PORT}`);
  log(`django verify url: ${VERIFY_URL}`);
  log(`guacd: ${GUACD_HOST}:${GUACD_PORT}`);
});
