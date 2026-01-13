import express from 'express';
import session from 'express-session';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import dotenv from 'dotenv';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;

// X OAuth 2.0 Configuration
const CLIENT_ID = process.env.X_CLIENT_ID;
const CLIENT_SECRET = process.env.X_CLIENT_SECRET;
const REDIRECT_URI = process.env.REDIRECT_URI || `http://localhost:${PORT}`;
const SCOPES = ['tweet.read', 'tweet.write', 'users.read', 'offline.access'];

// Session middleware
app.use(session({
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: { 
    secure: false, // Set to true if using HTTPS
    maxAge: 24 * 60 * 60 * 1000 // 24 hours
  }
}));

app.use(express.json());
app.use(express.static(join(__dirname, '../public')));

// Helper: Generate PKCE code verifier and challenge
function generatePKCE() {
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto
    .createHash('sha256')
    .update(codeVerifier)
    .digest('base64url');
  return { codeVerifier, codeChallenge };
}

// Helper: Generate state for CSRF protection
function generateState() {
  return crypto.randomBytes(16).toString('hex');
}

// Check if app is configured
app.get('/api/config-status', (req, res) => {
  res.json({
    configured: !!(CLIENT_ID && CLIENT_SECRET),
    authenticated: !!req.session.accessToken
  });
});

// Initiate OAuth flow
app.get('/auth/login', (req, res) => {
  if (!CLIENT_ID) {
    return res.redirect('/?error=missing_config');
  }

  const { codeVerifier, codeChallenge } = generatePKCE();
  const state = generateState();

  // Store in session for verification
  req.session.codeVerifier = codeVerifier;
  req.session.oauthState = state;

  const authUrl = new URL('https://x.com/i/oauth2/authorize');
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', CLIENT_ID);
  authUrl.searchParams.set('redirect_uri', REDIRECT_URI);
  authUrl.searchParams.set('scope', SCOPES.join(' '));
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  res.redirect(authUrl.toString());
});

// Serve main page (also handles OAuth callback)
app.get('/', async (req, res) => {
  const { code, state, error } = req.query;
  
  // If no OAuth params, serve the page
  if (!code && !state && !error) {
    return res.sendFile(join(__dirname, '../public/index.html'));
  }

  if (error) {
    return res.redirect(`/?error=${error}`);
  }

  if (!code || !state) {
    return res.redirect('/?error=missing_params');
  }

  // Verify state
  if (state !== req.session.oauthState) {
    return res.redirect('/?error=invalid_state');
  }

  try {
    // Exchange code for tokens
    const tokenResponse = await fetch('https://api.twitter.com/2/oauth2/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Authorization': `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64')}`
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: req.session.codeVerifier
      })
    });

    if (!tokenResponse.ok) {
      const errorData = await tokenResponse.text();
      console.error('Token exchange failed:', errorData);
      return res.redirect('/?error=token_exchange_failed');
    }

    const tokens = await tokenResponse.json();
    
    // Store tokens in session
    req.session.accessToken = tokens.access_token;
    req.session.refreshToken = tokens.refresh_token;
    req.session.tokenExpiry = Date.now() + (tokens.expires_in * 1000);

    // Clean up PKCE data
    delete req.session.codeVerifier;
    delete req.session.oauthState;

    res.redirect('/?success=true');
  } catch (err) {
    console.error('OAuth callback error:', err);
    res.redirect('/?error=callback_failed');
  }
});

// Get current user info
app.get('/api/me', async (req, res) => {
  if (!req.session.accessToken) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  try {
    const response = await fetch('https://api.twitter.com/2/users/me?user.fields=profile_image_url,description,public_metrics', {
      headers: {
        'Authorization': `Bearer ${req.session.accessToken}`
      }
    });

    if (!response.ok) {
      if (response.status === 401) {
        delete req.session.accessToken;
        return res.status(401).json({ error: 'Token expired' });
      }
      throw new Error('Failed to fetch user');
    }

    const data = await response.json();
    res.json(data);
  } catch (err) {
    console.error('Error fetching user:', err);
    res.status(500).json({ error: 'Failed to fetch user info' });
  }
});

// Get user's timeline (home timeline requires elevated access, so we get user's own tweets)
app.get('/api/tweets', async (req, res) => {
  if (!req.session.accessToken) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  try {
    // First get user ID
    const userResponse = await fetch('https://api.twitter.com/2/users/me', {
      headers: {
        'Authorization': `Bearer ${req.session.accessToken}`
      }
    });

    if (!userResponse.ok) {
      throw new Error('Failed to fetch user');
    }

    const userData = await userResponse.json();
    const userId = userData.data.id;

    // Get user's tweets
    const tweetsResponse = await fetch(
      `https://api.twitter.com/2/users/${userId}/tweets?max_results=20&tweet.fields=created_at,public_metrics,author_id&expansions=author_id&user.fields=profile_image_url,name,username`,
      {
        headers: {
          'Authorization': `Bearer ${req.session.accessToken}`
        }
      }
    );

    if (!tweetsResponse.ok) {
      const errorText = await tweetsResponse.text();
      console.error('Tweets API error:', errorText);
      throw new Error('Failed to fetch tweets');
    }

    const tweetsData = await tweetsResponse.json();
    res.json(tweetsData);
  } catch (err) {
    console.error('Error fetching tweets:', err);
    res.status(500).json({ error: 'Failed to fetch tweets' });
  }
});

// Get tweets by username
app.get('/api/tweets/:username', async (req, res) => {
  if (!req.session.accessToken) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  try {
    const { username } = req.params;

    // Get user ID from username
    const userResponse = await fetch(`https://api.twitter.com/2/users/by/username/${username}?user.fields=profile_image_url,description,public_metrics`, {
      headers: {
        'Authorization': `Bearer ${req.session.accessToken}`
      }
    });

    if (!userResponse.ok) {
      if (userResponse.status === 404) {
        return res.status(404).json({ error: 'User not found' });
      }
      throw new Error('Failed to fetch user');
    }

    const userData = await userResponse.json();
    const userId = userData.data.id;

    // Get user's tweets
    const tweetsResponse = await fetch(
      `https://api.twitter.com/2/users/${userId}/tweets?max_results=20&tweet.fields=created_at,public_metrics&expansions=author_id&user.fields=profile_image_url,name,username`,
      {
        headers: {
          'Authorization': `Bearer ${req.session.accessToken}`
        }
      }
    );

    if (!tweetsResponse.ok) {
      throw new Error('Failed to fetch tweets');
    }

    const tweetsData = await tweetsResponse.json();
    res.json({
      user: userData.data,
      tweets: tweetsData
    });
  } catch (err) {
    console.error('Error fetching tweets:', err);
    res.status(500).json({ error: 'Failed to fetch tweets' });
  }
});

// Logout
app.get('/auth/logout', (req, res) => {
  req.session.destroy();
  res.redirect('/');
});

app.listen(PORT, () => {
  console.log(`\n🐦 X Post Reader running at http://localhost:${PORT}`);
  console.log(`\n📋 Setup Instructions:`);
  if (!CLIENT_ID || !CLIENT_SECRET) {
    console.log(`   1. Go to https://developer.x.com/en/portal/dashboard`);
    console.log(`   2. Create a new project/app with OAuth 2.0 enabled`);
    console.log(`   3. Add http://localhost:${PORT}/callback as a callback URL`);
    console.log(`   4. Copy your Client ID and Client Secret`);
    console.log(`   5. Create a .env file with:`);
    console.log(`      X_CLIENT_ID=your_client_id`);
    console.log(`      X_CLIENT_SECRET=your_client_secret`);
    console.log(`   6. Restart the server\n`);
  } else {
    console.log(`   ✅ OAuth configured! Visit the URL above to login.\n`);
  }
});
