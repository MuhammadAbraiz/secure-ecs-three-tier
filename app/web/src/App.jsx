import { useEffect, useState } from "react";
import { completeSignIn, signIn, signOut } from "./auth.js";

async function api(token, path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
  });
  if (response.status === 401) throw new Error("Your session ended. Sign in again.");
  if (!response.ok) throw new Error(`Request failed (${response.status}).`);
  return response.status === 204 ? null : response.json();
}

export default function App() {
  const [config, setConfig] = useState(null);
  const [token, setToken] = useState(null);
  const [tasks, setTasks] = useState([]);
  const [title, setTitle] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    (async () => {
      try {
        // Settings come from the server at run time, so one image works anywhere.
        const cfg = await (await fetch("/config.json", { cache: "no-store" })).json();
        setConfig(cfg);
        const accessToken = await completeSignIn(cfg);
        if (accessToken) setToken(accessToken);
      } catch (e) {
        setError(e.message);
      }
    })();
  }, []);

  useEffect(() => {
    if (token) api(token, "/api/tasks").then(setTasks).catch((e) => setError(e.message));
  }, [token]);

  async function add(event) {
    event.preventDefault();
    try {
      const task = await api(token, "/api/tasks", { method: "POST", body: JSON.stringify({ title }) });
      setTasks([task, ...tasks]);
      setTitle("");
    } catch (e) { setError(e.message); }
  }

  async function toggle(task) {
    try {
      const updated = await api(token, `/api/tasks/${task.id}`, {
        method: "PATCH", body: JSON.stringify({ done: !task.done }),
      });
      setTasks(tasks.map((t) => (t.id === task.id ? updated : t)));
    } catch (e) { setError(e.message); }
  }

  async function remove(task) {
    try {
      await api(token, `/api/tasks/${task.id}`, { method: "DELETE" });
      setTasks(tasks.filter((t) => t.id !== task.id));
    } catch (e) { setError(e.message); }
  }

  if (!config) return <main><p>{error || "Loading…"}</p></main>;

  if (!token) {
    return (
      <main>
        <h1>Tasks</h1>
        {error && <p role="alert">{error}</p>}
        <button onClick={() => signIn(config)}>Sign in</button>
      </main>
    );
  }

  return (
    <main>
      <header>
        <h1>Tasks</h1>
        <button onClick={() => signOut(config)}>Sign out</button>
      </header>
      {error && <p role="alert">{error}</p>}
      <form onSubmit={add}>
        <input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200}
               placeholder="New task" aria-label="New task" required />
        <button type="submit">Add</button>
      </form>
      <ul>
        {tasks.map((task) => (
          <li key={task.id}>
            <label>
              <input type="checkbox" checked={task.done} onChange={() => toggle(task)} />
              {/* React escapes text, so a title like <script> renders as text. */}
              <span className={task.done ? "done" : ""}>{task.title}</span>
            </label>
            <button onClick={() => remove(task)} aria-label={`Delete ${task.title}`}>Delete</button>
          </li>
        ))}
      </ul>
    </main>
  );
}
