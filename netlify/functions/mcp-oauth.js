// Porta de entrada do /mcp: aceita o token de acesso OAuth (claude.ai) ou o TASKS_API_TOKEN fixo,
// e repassa para o servidor MCP existente (mcp.js), que continua inalterado.

const { verify, origin } = require('./oauth');
const mcp = require('./mcp');

exports.handler = async (event) => {
  const headers = { ...(event.headers || {}) };
  const auth = headers.authorization || headers.Authorization || '';
  const given = auth.replace(/^Bearer\s+/i, '');

  if (given && process.env.TASKS_API_TOKEN && verify(given, 'access')) {
    delete headers.Authorization;
    headers.authorization = 'Bearer ' + process.env.TASKS_API_TOKEN;
    event = { ...event, headers };
  }

  const res = await mcp.handler(event);
  if (res.statusCode === 401) {
    res.headers = {
      ...(res.headers || {}),
      'WWW-Authenticate': `Bearer resource_metadata="${origin(event)}/.well-known/oauth-protected-resource"`,
    };
  }
  return res;
};
