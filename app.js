import express from "express";
import * as db from "./data/db.js";
import bcrypt from "bcrypt";

const PORT = 3000;
const app = express();
app.use(express.json());

app.get("/users", (req, res) => {
  const users = db.getUsers();
  res.status(200).json(users);
});

app.get("/users/:id", (req, res) => {
  const user = db.getUserById(+req.params.id);
  if (!user) return res.status(404).json({ message: "User not found" });
  res.json(user);
});

app.post("/users", async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ message: "Missing some data" });

  const salt = await bcrypt.genSalt();
  const hashedPassword = await bcrypt.hash(password, salt);
  const saved = db.saveUser(name, email, hashedPassword);
  const user = db.getUserById(saved.lastInsertRowid);
  res.status(201).json(user);
});

app.put("/users/:id", (req, res) => {
  const id = +req.params.id;
  let user = db.getUserById(id);
  if (!user) return res.status(404).json({ message: "User not found" });
  const { name, email, password } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ message: "Missing some data" });

  const salt = bcrypt.genSaltSync();
  const hashedPassword = bcrypt.hashSync(password, salt);
  db.updateUser(id, name, email, hashedPassword);
  user = db.getUserById(id);
  res.status(200).json(user);
});

app.delete("/users/:id", (req, res) => {
  const user = db.getUserById(+req.params.id);
  if (!user) return res.status(404).json({ message: "User not found" });
  db.deleteUser(+req.params.id);
  res.json({ message: "Delete success" });
});

app.post("/users/login", (req, res, next) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ message: "Invalid credentials" });
  const user = db.getUserByEmail(email);
  if (!user) return res.status(400).json({ message: "Invalid credentials" });
  if (!bcrypt.compareSync(password, user.password))
    return res.status(400).json({ message: "Invalid credentials" });
  res.json({ message: "Login success" });
});

//univerzális hibakezelés
app.use((err, req, res, next) => {
  if (err) res.status(500).json({ error: err.message });
});

app.listen(PORT, () => {
  console.log(`Server runs on port ${PORT}`);
});
