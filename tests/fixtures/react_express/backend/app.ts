import express from "express";
import usersRouter from "./routes/users";

const app = express();
app.use(express.json());
app.use("/api/users", usersRouter);

app.get("/health", (req, res) => {
  res.json({ ok: true });
});

export default app;
