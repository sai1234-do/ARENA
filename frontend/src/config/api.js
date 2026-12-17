
const LOCAL_API_URL = "http://127.0.0.1:8000";

// Local development uses the local FastAPI server.
// Production uses the same-origin Vercel proxy.
export const API_BASE_URL = (
  import.meta.env.DEV ? LOCAL_API_URL : ""
).replace(/\/+$/, "");
