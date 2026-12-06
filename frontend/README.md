# PhishSense Dashboard

The React dashboard signs users in through the PhishSense API and provides URL
prediction, personal scan history, and scan analytics.

## Run locally

1. Start the backend and configure its PostgreSQL database and `SECRET_KEY`.
2. From this directory, install dependencies and start the frontend:

   ```bash
   npm install
   npm run dev
   ```

3. Open the Vite URL shown in the terminal, then sign in or create an account.

The Vite development server proxies `/api` requests to `http://127.0.0.1:8000`.
Set `VITE_API_PROXY_TARGET` in `.env.local` to use another backend origin. To
use a directly accessible API URL instead, set `VITE_API_BASE_URL` to a URL
ending in `/api/v1`; the API must allow the frontend's origin.

## Build

```bash
npm run build
npm run preview
```

The API token is held in `sessionStorage` and is cleared when the user signs out
or closes the browser tab.
