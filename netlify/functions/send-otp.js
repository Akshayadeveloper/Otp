
// Netlify Serverless Function: /.netlify/functions/send-otp
// Runs on Netlify's backend server so Fast2SMS accepts the API key securely.

const crypto = require('crypto');

const API_KEY =
  process.env.FAST2SMS_API_KEY ||
  'cYtPLPI1UbG7JcnnSyRrxt9Noa9ZTS55FwYflFiX8vNNUjpSVYs3LkvsAiSG90buUUgWnoq9YgnhAjIg';

const SIGNING_SECRET = crypto.createHash('sha256').update(API_KEY).digest('hex');

function createSignedOtp(phone, otp, expiresAt) {
  return crypto
    .createHmac('sha256', SIGNING_SECRET)
    .update(`${phone}:${otp}:${expiresAt}`)
    .digest('hex');
}

exports.handler = async function (event) {
  const headers = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Content-Type': 'application/json',
  };

  if (event.httpMethod === 'OPTIONS') {
    return { statusCode: 204, headers, body: '' };
  }

  if (event.httpMethod !== 'POST') {
    return {
      statusCode: 405,
      headers,
      body: JSON.stringify({ success: false, error: 'Method not allowed' }),
    };
  }

  try {
    const body = JSON.parse(event.body || '{}');
    const action = body.action || 'send';
    const rawDigits = String(body.phone || '').replace(/\D/g, '');
    const mobile10 =
      rawDigits.length === 12 && rawDigits.startsWith('91')
        ? rawDigits.slice(2)
        : rawDigits;

    if (!/^[6-9]\d{9}$/.test(mobile10)) {
      return {
        statusCode: 400,
        headers,
        body: JSON.stringify({ success: false, error: 'Enter a valid 10-digit Indian mobile number' }),
      };
    }

    // -------------------------------------------------------------------------
    // ACTION 1: GENERATE & DISPATCH 6-DIGIT OTP FROM SERVER
    // -------------------------------------------------------------------------
    if (action === 'send') {
      const otp = crypto.randomInt(100000, 999999).toString();
      const expiresAt = Date.now() + 5 * 60 * 1000;
      const signature = createSignedOtp(mobile10, otp, expiresAt);

      const response = await fetch('https://www.fast2sms.com/dev/bulkV2', {
        method: 'POST',
        headers: {
          authorization: API_KEY,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          route: 'q',
          message: `Your verification OTP is ${otp}. Valid for 5 minutes.`,
          flash: 0,
          numbers: mobile10,
        }),
      });

      const data = await response.json();

      if (!data || data.return !== true) {
        const msg = Array.isArray(data?.message)
          ? data.message.join(', ')
          : data?.message || 'SMS gateway rejected request';
        return {
          statusCode: 400,
          headers,
          body: JSON.stringify({ success: false, error: msg }),
        };
      }

      return {
        statusCode: 200,
        headers,
        body: JSON.stringify({
          success: true,
          expiresAt,
          signature,
        }),
      };
    }

    // -------------------------------------------------------------------------
    // ACTION 2: VERIFY ENTERED 6-DIGIT OTP
    // -------------------------------------------------------------------------
    if (action === 'verify') {
      const submittedOtp = String(body.otp || '').trim();
      const expiresAt = Number(body.expiresAt || 0);
      const signature = String(body.signature || '');

      if (!/^\d{6}$/.test(submittedOtp)) {
        return {
          statusCode: 400,
          headers,
          body: JSON.stringify({ success: false, error: 'Enter a valid 6-digit OTP' }),
        };
      }

      if (!expiresAt || !signature) {
        return {
          statusCode: 400,
          headers,
          body: JSON.stringify({ success: false, error: 'Session expired. Request a new OTP.' }),
        };
      }

      if (Date.now() > expiresAt) {
        return {
          statusCode: 400,
          headers,
          body: JSON.stringify({ success: false, error: 'OTP expired. Request a new code.' }),
        };
      }

      const expectedSig = createSignedOtp(mobile10, submittedOtp, expiresAt);
      if (expectedSig !== signature) {
        return {
          statusCode: 400,
          headers,
          body: JSON.stringify({ success: false, error: 'Incorrect OTP entered.' }),
        };
      }

      const accountId = `NTHG-${crypto.randomInt(100000, 999999)}`;
      return {
        statusCode: 200,
        headers,
        body: JSON.stringify({
          success: true,
          verified: true,
          accountId,
        }),
      };
    }

    return {
      statusCode: 400,
      headers,
      body: JSON.stringify({ success: false, error: 'Unsupported action' }),
    };
  } catch (err) {
    return {
      statusCode: 500,
      headers,
      body: JSON.stringify({ success: false, error: 'Server error dispatching OTP' }),
    };
  }
};
