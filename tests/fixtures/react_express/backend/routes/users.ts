import { Router } from "express";

const usersRouter = Router();

function requireAuth(req, res, next) {
  next();
}

function listUsers(req, res) {
  db.query("SELECT id, name FROM users");
  res.json([]);
}

function updateUser(req, res) {
  const id = req.params.id;
  db.query(`UPDATE users SET name = '${req.body.name}' WHERE id = ${id}`);
  res.json({ updated: true });
}

usersRouter.get("/", requireAuth, listUsers);
usersRouter.post("/:id", requireAuth, updateUser);

export default usersRouter;
