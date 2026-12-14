# API contract (what the real backend will return)

All calls are relative to the same origin (no base URL, no CORS):

- POST /api/chat       body {"messages":[{"role":"user"|"assistant","content":"..."}]}
                       -> 200 {"reply": string, "tool_calls": [{"name": string, "result": string}]}
- GET  /api/portfolio  -> 200 same shape as mock_portfolio.json
- GET  /api/account    -> 200 same shape as mock_account.json
- POST /api/login      (later) body {"email","password"} -> 200 {"ok":true} + session cookie
                       -> 401 {"error":"invalid credentials"}

The UI never sends a client id. The server decides who the user is.
