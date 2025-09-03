import express from "express";
import mongoose from "mongoose";
import dotenv from "dotenv";
import cors from "cors";
import morgan from "morgan";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());
app.use(morgan("dev"));

/* ---------- DB ---------- */
mongoose
  .connect(process.env.MONGODB_URI, { autoIndex: true })
  .then(() => console.log("MongoDB connected"))
  .catch((e) => {
    console.error("MongoDB connection error:", e.message);
    process.exit(1);
  });

/* ---------- Models ---------- */
const userSchema = new mongoose.Schema(
  {
    email: { type: String, required: true, unique: true, index: true },
    passwordHash: { type: String, required: true }
  },
  { timestamps: true }
);

const taskSchema = new mongoose.Schema(
  {
    title: { type: String, required: true },
    description: { type: String, default: "" },
    completed: { type: Boolean, default: false },
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", index: true }
  },
  { timestamps: true }
);

const User = mongoose.model("User", userSchema);
const Task = mongoose.model("Task", taskSchema);

/* ---------- Helpers ---------- */
const signToken = (userId) =>
  jwt.sign({ sub: userId }, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES || "7d"
  });

const auth = (req, res, next) => {
  try {
    const hdr = req.headers.authorization || "";
    const token = hdr.startsWith("Bearer ") ? hdr.slice(7) : null;
    if (!token) return res.status(401).json({ error: "Missing token" });
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = payload.sub;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
};

/* ---------- Auth Routes ---------- */
app.post("/auth/register", async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: "Email & password required" });

    const existing = await User.findOne({ email });
    if (existing) return res.status(409).json({ error: "Email already in use" });

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({ email, passwordHash });
    const token = signToken(user._id);
    return res.status(201).json({ token, user: { id: user._id, email: user.email } });
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
});

app.post("/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: "Email & password required" });
    const user = await User.findOne({ email });
    if (!user) return res.status(401).json({ error: "Invalid credentials" });

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(401).json({ error: "Invalid credentials" });

    const token = signToken(user._id);
    return res.json({ token, user: { id: user._id, email: user.email } });
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
});

/* ---------- Task Routes (Protected) ---------- */
// Create
app.post("/tasks", auth, async (req, res) => {
  try {
    const { title, description = "" } = req.body || {};
    if (!title) return res.status(400).json({ error: "Title is required" });
    const task = await Task.create({ title, description, user: req.userId });
    return res.status(201).json(task);
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
});

// List (with simple filters & sort)
app.get("/tasks", auth, async (req, res) => {
  try {
    const { completed, q, sort = "-createdAt" } = req.query;
    const filter = { user: req.userId };
    if (completed === "true") filter.completed = true;
    if (completed === "false") filter.completed = false;
    if (q) filter.title = { $regex: q, $options: "i" };

    const tasks = await Task.find(filter).sort(sort);
    return res.json(tasks);
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
});

// Read one
app.get("/tasks/:id", auth, async (req, res) => {
  try {
    const task = await Task.findOne({ _id: req.params.id, user: req.userId });
    if (!task) return res.status(404).json({ error: "Not found" });
    return res.json(task);
  } catch (e) {
    return res.status(400).json({ error: "Invalid id" });
  }
});

// Update (edit)
app.put("/tasks/:id", auth, async (req, res) => {
  try {
    const { title, description, completed } = req.body || {};
    const updates = {};
    if (title !== undefined) updates.title = title;
    if (description !== undefined) updates.description = description;
    if (completed !== undefined) updates.completed = !!completed;

    const task = await Task.findOneAndUpdate(
      { _id: req.params.id, user: req.userId },
      { $set: updates },
      { new: true }
    );
    if (!task) return res.status(404).json({ error: "Not found" });
    return res.json(task);
  } catch (e) {
    return res.status(400).json({ error: "Invalid id" });
  }
});

// Delete
app.delete("/tasks/:id", auth, async (req, res) => {
  try {
    const task = await Task.findOneAndDelete({ _id: req.params.id, user: req.userId });
    if (!task) return res.status(404).json({ error: "Not found" });
    return res.json({ success: true });
  } catch (e) {
    return res.status(400).json({ error: "Invalid id" });
  }
});

// Toggle status (pending/completed)
app.patch("/tasks/:id/toggle", auth, async (req, res) => {
  try {
    const task = await Task.findOne({ _id: req.params.id, user: req.userId });
    if (!task) return res.status(404).json({ error: "Not found" });
    task.completed = !task.completed;
    await task.save();
    return res.json(task);
  } catch (e) {
    return res.status(400).json({ error: "Invalid id" });
  }
});

/* ---------- Health ---------- */
app.get("/", (_req, res) => res.json({ ok: true }));

/* ---------- Error Fallback ---------- */
app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Server error" });
});

/* ---------- Start ---------- */
const port = process.env.PORT || 4000;
app.listen(port, () => console.log(`API listening on http://localhost:${port}`));
