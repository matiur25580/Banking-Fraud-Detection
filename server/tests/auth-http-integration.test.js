const http = require('http');
const express = require('express');
const bcrypt = require('bcryptjs');

global.__authIntegrationState = {
  user: null,
  sessions: [],
  challenges: [],
  emails: [],
  auditEvents: [],
  nextId: 1
};

jest.mock('../src/models/User', () => ({
  findOne: jest.fn(query => ({
    select: async () => {
      const state = global.__authIntegrationState;
      if (query.email) return state.user && state.user.email === query.email ? state.user : null;
      if (query.$or) {
        const value = query.$or[0].email || query.$or[1].uid;
        return state.user && (state.user.email === String(value).toLowerCase() || state.user.uid === value)
          ? state.user : null;
      }
      return null;
    }
  })),
  find: jest.fn(query => ({
    select() { return this; },
    limit() { return this; },
    lean: async () => {
      const user = global.__authIntegrationState.user;
      return user && user.email === query.email ? [{ _id: user._id, email: user.email }] : [];
    }
  })),
  findById: jest.fn(id => ({
    select: async () => {
      const user = global.__authIntegrationState.user;
      return user && String(user._id) === String(id) ? user : null;
    }
  })),
  updateOne: jest.fn(async (query, update) => {
    const user = global.__authIntegrationState.user;
    if (!user || String(user._id) !== String(query._id) || (query.email && user.email !== query.email)) {
      return { modifiedCount: 0 };
    }
    if (update.$set) Object.assign(user, update.$set);
    if (update.$inc) for (const [key, value] of Object.entries(update.$inc)) user[key] = (user[key] || 0) + value;
    return { modifiedCount: 1 };
  }),
  create: jest.fn()
}));

jest.mock('../src/models/RefreshSession', () => ({
  create: jest.fn(async doc => {
    const session = { _id: String(global.__authIntegrationState.nextId++), revokedAt: null, replacedByHash: null, ...doc };
    global.__authIntegrationState.sessions.push(session);
    return session;
  }),
  findOne: jest.fn(async query => global.__authIntegrationState.sessions.find(s => s.tokenHash === query.tokenHash) || null),
  findOneAndUpdate: jest.fn(async (query, update) => {
    const session = global.__authIntegrationState.sessions.find(s =>
      String(s._id) === String(query._id) && !s.revokedAt && !s.replacedByHash && s.expiresAt > query.expiresAt.$gt
    );
    if (!session) return null;
    Object.assign(session, update.$set);
    return session;
  }),
  deleteOne: jest.fn(async query => {
    const state = global.__authIntegrationState;
    state.sessions = state.sessions.filter(s => s.tokenHash !== query.tokenHash);
    return { deletedCount: 1 };
  }),
  updateMany: jest.fn(async (query, update) => {
    const state = global.__authIntegrationState;
    let modifiedCount = 0;
    for (const session of state.sessions) {
      if (String(session.userId) === String(query.userId) && (!query.familyId || session.familyId === query.familyId) && (!query.revokedAt || !session.revokedAt)) {
        Object.assign(session, update.$set);
        modifiedCount++;
      }
    }
    return { modifiedCount };
  })
}));

jest.mock('../src/models/PasswordResetChallenge', () => ({
  create: jest.fn(async doc => {
    const challenge = { _id: String(global.__authIntegrationState.nextId++), attempts: 0, consumedAt: null, ...doc };
    global.__authIntegrationState.challenges.push(challenge);
    return challenge;
  }),
  deleteOne: jest.fn(async query => {
    const state = global.__authIntegrationState;
    state.challenges = state.challenges.filter(c => String(c._id) !== String(query._id));
    return { deletedCount: 1 };
  }),
  findOne: jest.fn(query => ({
    sort: async () => global.__authIntegrationState.challenges
      .filter(c => c.email === query.email && !c.consumedAt && c.expiresAt > query.expiresAt.$gt && c.attempts < query.attempts.$lt)
      .sort((a, b) => b.createdAt - a.createdAt)[0] || null
  })),
  updateOne: jest.fn(async (query, update) => {
    const challenge = global.__authIntegrationState.challenges.find(c => String(c._id) === String(query._id) && !c.consumedAt && c.attempts < query.attempts.$lt);
    if (challenge) challenge.attempts += update.$inc.attempts;
    return { modifiedCount: challenge ? 1 : 0 };
  }),
  findOneAndUpdate: jest.fn(async (query, update) => {
    const challenge = global.__authIntegrationState.challenges.find(c =>
      String(c._id) === String(query._id) && !c.consumedAt && c.attempts < query.attempts.$lt &&
      c.expiresAt > query.expiresAt.$gt && c.codeHash === query.codeHash
    );
    if (challenge) Object.assign(challenge, update.$set);
    return challenge || null;
  }),
  updateMany: jest.fn(async (query, update) => {
    let modifiedCount = 0;
    for (const challenge of global.__authIntegrationState.challenges) {
      if (String(challenge.userId) === String(query.userId) && !challenge.consumedAt) {
        Object.assign(challenge, update.$set);
        modifiedCount++;
      }
    }
    return { modifiedCount };
  })
}));

jest.mock('../src/models/AuditEvent', () => ({}));
jest.mock('../src/security/audit', () => ({
  recordSecurityEvent: jest.fn(async (req, event) => {
    global.__authIntegrationState.auditEvents.push(event);
  }),
  hashSubject: jest.fn(value => String(value))
}));
jest.mock('nodemailer', () => ({
  createTransport: jest.fn(() => ({
    sendMail: jest.fn(async message => {
      global.__authIntegrationState.emails.push(message);
      return { messageId: 'test-message' };
    })
  }))
}));

const authRouter = require('../src/routes/auth');

function startServer() {
  const app = express();
  app.use(express.json());
  app.use('/api/auth', authRouter);
  const server = http.createServer(app);
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server)));
}

function send(server, method, path, body, cookie, csrf) {
  const address = server.address();
  const payload = body === undefined ? '' : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port: address.port,
      method,
      path,
      headers: {
        ...(payload ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) } : {}),
        ...(cookie ? { cookie } : {}),
        ...(csrf ? { 'x-csrf-token': csrf } : {})
      }
    }, res => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => resolve({
        status: res.statusCode,
        body: data ? JSON.parse(data) : {},
        cookies: res.headers['set-cookie'] || []
      }));
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function cookieValue(cookies, name) {
  const item = cookies.find(value => value.startsWith(name + '='));
  return item ? item.split(';')[0] : '';
}

describe('auth HTTP integration: refresh cookies and SMTP password recovery', () => {
  let server;
  let originalPasswordHash;

  beforeAll(async () => {
    process.env.JWT_SECRET = 'integration-test-only-secret-with-at-least-32-characters';
    process.env.EMAIL_USER = 'smtp-test@example.test';
    process.env.EMAIL_PASS = 'not-a-real-credential';
    process.env.SMTP_HOST = '127.0.0.1';
    process.env.SMTP_PORT = '1025';
    originalPasswordHash = await bcrypt.hash('Initial-password-123!', 4);
    global.__authIntegrationState.user = {
      _id: 'user-integration-1',
      uid: 'CINTEGRATION',
      name: 'Integration Customer',
      email: 'customer@example.test',
      role: 'Customer',
      dob: '01011990',
      password: originalPasswordHash,
      tokenVersion: 0
    };
    server = await startServer();
  });

  beforeEach(() => {
    const state = global.__authIntegrationState;
    state.sessions = [];
    state.challenges = [];
    state.emails = [];
    state.auditEvents = [];
    state.user.password = originalPasswordHash;
    state.user.tokenVersion = 0;
  });

  afterAll(async () => {
    if (server) await new Promise(resolve => server.close(resolve));
    delete process.env.JWT_SECRET;
    delete process.env.EMAIL_USER;
    delete process.env.EMAIL_PASS;
    delete process.env.SMTP_HOST;
    delete process.env.SMTP_PORT;
  });

  test('login issues HttpOnly refresh cookie and refresh rotates it; replay revokes the family', async () => {
    const login = await send(server, 'POST', '/api/auth/login', {
      email: 'customer@example.test',
      password: 'Initial-password-123!',
      role: 'Customer'
    });
    expect(login.status).toBe(200);
    expect(login.body.token).toBeTruthy();

    const oldRefresh = cookieValue(login.cookies, 'trustshield_refresh');
    const oldCsrfCookie = cookieValue(login.cookies, 'trustshield_csrf');
    expect(oldRefresh).toBeTruthy();
    expect(oldCsrfCookie).toBeTruthy();
    expect(login.cookies.find(value => value.startsWith('trustshield_refresh=')).toLowerCase()).toContain('httponly');

    const oldCsrf = decodeURIComponent(oldCsrfCookie.split('=')[1]);
    const rotated = await send(server, 'POST', '/api/auth/refresh', {}, oldRefresh + '; ' + oldCsrfCookie, oldCsrf);
    expect(rotated.status).toBe(200);
    expect(rotated.body.token).toBeTruthy();
    const newRefresh = cookieValue(rotated.cookies, 'trustshield_refresh');
    expect(newRefresh).toBeTruthy();
    expect(newRefresh).not.toBe(oldRefresh);
    expect(global.__authIntegrationState.sessions).toHaveLength(2);
    expect(global.__authIntegrationState.sessions[0].replacedByHash).toBeTruthy();

    const replay = await send(server, 'POST', '/api/auth/refresh', {}, oldRefresh + '; ' + oldCsrfCookie, oldCsrf);
    expect(replay.status).toBe(401);
    expect(global.__authIntegrationState.sessions.every(session => session.revokedAt instanceof Date)).toBe(true);
    expect(global.__authIntegrationState.auditEvents.some(event => event.action === 'auth.refresh_replay')).toBe(true);
  });

  test('refresh rejects a missing or mismatched CSRF token', async () => {
    const login = await send(server, 'POST', '/api/auth/login', {
      email: 'customer@example.test', password: 'Initial-password-123!'
    });
    const refreshCookie = cookieValue(login.cookies, 'trustshield_refresh');
    const csrfCookie = cookieValue(login.cookies, 'trustshield_csrf');
    const denied = await send(server, 'POST', '/api/auth/refresh', {}, refreshCookie + '; ' + csrfCookie, 'wrong-token');
    expect(denied.status).toBe(403);
    expect(global.__authIntegrationState.sessions).toHaveLength(1);
  });

  test('forgot-password sends a real transport message and a valid OTP resets password once', async () => {
    const forgot = await send(server, 'POST', '/api/auth/password/forgot', { email: 'customer@example.test' });
    expect(forgot.status).toBe(202);
    expect(forgot.body.msg).toMatch(/If an eligible account exists/);
    expect(global.__authIntegrationState.emails).toHaveLength(1);
    expect(global.__authIntegrationState.challenges).toHaveLength(1);

    const emailText = global.__authIntegrationState.emails[0].text;
    const code = emailText.match(/code is (\d{6})/)[1];
    const reset = await send(server, 'POST', '/api/auth/password/reset', {
      email: 'customer@example.test',
      code,
      newPassword: 'Replacement-password-456!'
    });
    expect(reset.status).toBe(200);
    expect(await bcrypt.compare('Replacement-password-456!', global.__authIntegrationState.user.password)).toBe(true);
    expect(global.__authIntegrationState.user.tokenVersion).toBe(1);
    expect(global.__authIntegrationState.challenges[0].consumedAt).toBeInstanceOf(Date);
    expect(global.__authIntegrationState.auditEvents.some(event => event.action === 'auth.password_reset')).toBe(true);

    const replay = await send(server, 'POST', '/api/auth/password/reset', {
      email: 'customer@example.test',
      code,
      newPassword: 'Another-password-789!'
    });
    expect(replay.status).toBe(400);
    expect(await bcrypt.compare('Replacement-password-456!', global.__authIntegrationState.user.password)).toBe(true);
  });

  test('unknown accounts receive the same recovery response and no email is sent', async () => {
    const response = await send(server, 'POST', '/api/auth/password/forgot', { email: 'unknown@example.test' });
    expect(response.status).toBe(202);
    expect(response.body).toEqual({ msg: 'If an eligible account exists, password recovery instructions will be sent.' });
    expect(global.__authIntegrationState.emails).toHaveLength(0);
    expect(global.__authIntegrationState.challenges).toHaveLength(0);
  });
});
