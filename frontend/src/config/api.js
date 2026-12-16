
const LOCAL_API_URL = "http://127.0.0.1:8000";

export const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || LOCAL_API_URL
).replace(/\/+$/, "");
