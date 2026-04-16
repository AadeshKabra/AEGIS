import express from "express";

const app = express();

app.get("/", (req, res) => {
  // Intentionally unsafe for demo scanners.
  const name = req.query.name || "world";
  res.send(`<h1>Hello ${name}</h1>`); // demo
});

app.listen(3005, () => console.log("demo target app on 3005"));

