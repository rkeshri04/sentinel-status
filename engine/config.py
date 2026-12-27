"""What to monitor, and how the pieces depend on each other."""


def _p(name, group, url, status_page=None, components=None, depends_on=()):
    """components: regex picking the status-page components that match this URL. None means any."""
    return {"name": name, "group": group, "url": url, "status_page": status_page,
            "components": components, "depends_on": list(depends_on)}


# Live API and auth endpoints. A fast 401/403 is healthy: it proves routing, WAF and auth are up.
DEFAULT_PLATFORMS = [
    _p("GitHub", "Developer platforms", "https://api.github.com/rate_limit", "https://www.githubstatus.com", r"^API Requests|^Git Operations"),
    _p("Supabase", "Developer platforms", "https://api.supabase.com/v1/projects", "https://status.supabase.com", r"^(Auth|Dashboard|API|Management)", ["Cloudflare", "AWS"]),
    _p("Vercel", "Developer platforms", "https://api.vercel.com/v2/user", "https://www.vercel-status.com", r"^(API|Dashboard|CDN)$", ["AWS"]),
    _p("Cloudflare", "Developer platforms", "https://api.cloudflare.com/client/v4/user/tokens/verify", "https://www.cloudflarestatus.com", r"^(API|Dashboard|CDN/Cache|Network)$"),
    _p("AWS us-east-1", "Developer platforms", "https://dynamodb.us-east-1.amazonaws.com/ping", depends_on=["AWS"]),

    _p("OpenAI", "AI", "https://api.openai.com/v1/models", "https://status.openai.com", r"^(Chat Completions|Responses|Embeddings|Login)$", ["Cloudflare"]),
    _p("Anthropic", "AI", "https://api.anthropic.com/v1/models", "https://status.claude.com", r"^Claude API"),
    _p("Gemini", "AI", "https://generativelanguage.googleapis.com/v1beta/models", depends_on=["Google"]),
    _p("Hugging Face", "AI", "https://huggingface.co/api/models?limit=1"),
    _p("Pinecone", "AI", "https://api.pinecone.io/indexes", "https://status.pinecone.io", r"^(Index Management|Serverless Indexes)$"),

    _p("PyPI", "Package registries", "https://pypi.org/simple/pip/", "https://status.python.org", r"^(PyPI|pypi\.org - (General|CDN|Backends))$", ["Fastly"]),
    _p("npm", "Package registries", "https://registry.npmjs.org/-/ping", "https://status.npmjs.org", r"^Package installation", ["Cloudflare"]),
    _p("crates.io", "Package registries", "https://index.crates.io/se/rd/serde", "https://status.crates.io", r"^crates\.io"),
    _p("Docker Hub", "Package registries", "https://registry-1.docker.io/v2/", "https://www.dockerstatus.com", r"^Docker (Hub Registry|Authentication)"),
    _p("RubyGems", "Package registries", "https://rubygems.org/api/v1/gems/rake.json", "https://status.rubygems.org", r"^(Application|Gem Downloads|Dependency API|Gem Index API)$", ["Fastly"]),

    _p("Google sign-in", "Identity", "https://accounts.google.com/.well-known/openid-configuration", depends_on=["Google"]),
    _p("Apple sign-in", "Identity", "https://appleid.apple.com/.well-known/openid-configuration"),
    _p("Okta", "Identity", "https://login.okta.com/.well-known/openid-configuration"),
    _p("Auth0", "Identity", "https://auth0.auth0.com/.well-known/openid-configuration"),
    _p("Clerk", "Identity", "https://api.clerk.com/v1/users", "https://status.clerk.com", r"^(Authentication|Session management)"),

    _p("Stripe", "Payments and messaging", "https://api.stripe.com/v1/charges", "https://www.stripestatus.com", r"^Stripe API", ["AWS"]),
    _p("Plaid", "Payments and messaging", "https://production.plaid.com/institutions/get", "https://status.plaid.com", r"^API - Production"),
    _p("Twilio", "Payments and messaging", "https://api.twilio.com/2010-04-01/Accounts.json", "https://status.twilio.com", r"^(REST API|TwiML|Console)$"),
    _p("SendGrid", "Payments and messaging", "https://api.sendgrid.com/v3/scopes", "https://status.sendgrid.com", r"SendGrid|^(Mail Sending|API v3|Email API)"),
    _p("Resend", "Payments and messaging", "https://api.resend.com/emails", "https://resend-status.com", r"^(General API|Single Email|SMTP)$"),

    _p("Discord", "Consumer apps", "https://discord.com/api/v10/gateway", "https://discordstatus.com", r"^(API|Gateway)$", ["Cloudflare"]),
    _p("Reddit", "Consumer apps", "https://www.reddit.com/", "https://www.redditstatus.com", r"^(Desktop Web|reddit\.com|Reddit Infrastructure)$", ["Fastly"]),
    _p("Netflix", "Consumer apps", "https://www.netflix.com/login", depends_on=["AWS"]),
    _p("Twitch", "Consumer apps", "https://id.twitch.tv/oauth2/validate", "https://status.twitch.tv", r"^(Login|Web)$", ["AWS"]),
    _p("YouTube", "Consumer apps", "https://www.googleapis.com/youtube/v3/videos", depends_on=["Google"]),
    _p("Spotify", "Consumer apps", "https://api.spotify.com/v1/me", depends_on=["Google"]),
]

# Real requests that run only when the user sets the key. Each one is free or costs a fraction of a cent a day.
# The variables have their own names so that a key set for another program never starts spending here.
DEEP_CHECKS = [
    {"platform": "OpenAI", "key_env": "SENTINEL_OPENAI_KEY", "method": "POST", "url": "https://api.openai.com/v1/responses",
     "headers": {"Authorization": "Bearer {key}"}, "expect": "output",
     "json": {"model": "gpt-6-luna", "input": "Hi", "max_output_tokens": 16, "reasoning": {"effort": "none"}, "store": False}},
    {"platform": "Anthropic", "key_env": "SENTINEL_ANTHROPIC_KEY", "method": "POST", "url": "https://api.anthropic.com/v1/messages",
     "headers": {"x-api-key": "{key}", "anthropic-version": "2026-10-21"}, "expect": "content",
     "json": {"model": "claude-haiku-5-5", "max_tokens": 1, "thinking": {"type": "disabled"}, "messages": [{"role": "user", "content": "Hi"}]}},
    {"platform": "Stripe", "key_env": "SENTINEL_STRIPE_TEST_KEY", "key_prefixes": ["sk_test_", "rk_test_"], "method": "GET",
     "url": "https://api.stripe.com/v1/balance", "headers": {"Authorization": "Bearer {key}"}, "expect": "available"},
    {"platform": "GitHub", "key_env": "SENTINEL_GITHUB_TOKEN", "method": "GET", "url": "https://api.github.com/user",
     "headers": {"Authorization": "Bearer {key}"}, "expect": "login"},
]

# Providers whose own health we probe directly.
PROVIDER_PROBES = {"Cloudflare": "Cloudflare", "AWS": "AWS us-east-1", "Vercel": "Vercel"}

# Substrings of ASN names -> provider names used in the dependency graph.
NETWORK_OWNERS = {"CLOUDFLARE": "Cloudflare", "AMAZON": "AWS", "FASTLY": "Fastly", "GOOGLE": "Google",
                  "MICROSOFT": "Azure", "AKAMAI": "Akamai", "GITHUB": "GitHub", "APPLE": "Apple", "NETFLIX": "Netflix",
                  "ANTHROPIC": "Anthropic"}

GLOBAL_LOCATIONS = [
    {"continent": "NA"},
    {"continent": "EU"},
    {"continent": "AS"},
    {"continent": "SA"},
    {"continent": "AF"},
    {"continent": "OC"},
]
