import express from "express";
import argon2 from "argon2";

function generateSecureRandomString() {
  // Human readable alphabet (a-z, 0-9 without l, o, 0, 1 to avoid confusion)
  const alphabet = "abcdefghijkmnpqrstuvwxyz23456789";

  // Generate 24 bytes = 192 bits of entropy.
  // We're only going to use 5 bits per byte so the total entropy will be 192 * 5 / 8 = 120 bits
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);

  let id = "";
  for (let i = 0; i < bytes.length; i++) {
    // >> 3 "removes" the right-most 3 bits of the byte
    id += alphabet[bytes[i] >> 3];
  }
  return id;
}

const PORT = 3000;
const HOST = "0.0.0.0";

const users = [
  {
    id: 1,
    email: "lloyet@edenschool.fr",
    password: "toto",
  },
  {
    id: 2,
    email: "toto@edenschool.fr",
    password: "tutu",
  },
];

const sessions = [];

const app = express()
  .use(express.urlencoded({ extended: true }))
  .post("/login", async (request, response, next) => {
    const { email, password } = request.body;

    if (!email || !password) {
      return response.sendStatus(400);
    }

    const userFound = users.find((user) => user.email === email);

    if (!userFound) {
      return response.sendStatus(404);
    }

    if (userFound.password !== password) {
      return response.sendStatus(401);
    }

    const tokenId = generateSecureRandomString();
    const tokenEncrypted = await argon2.hash(tokenId);
    const session = Buffer.from(`${userFound.id}.${tokenId}`).toString(
      "base64"
    );

    const sessionRow = {
      id: tokenId,
      userId: userFound.id,
      hash: tokenEncrypted,
    };

    sessions.push(sessionRow);

    response.status(200).json({
      session,
    });
  })
  .get("/users/:userid", (request, response, next) => {
    const { userid } = request.params;

    const tokenSplit = request.headers.authorization.split(" ");

    if (tokenSplit[0] !== "Bearer" || tokenSplit.length < 2) {
      return response.sendStatus(401);
    }

    const session = Buffer.from(tokenSplit[1], "base64").toString("utf-8");
    const sessionSplit = session.split(".");

    if (sessionSplit.length !== 2) {
      return response.sendStatus(401);
    }

    const sessionUserId = sessionSplit[0];
    const sessionId = sessionSplit[1];

    const sessionFound = sessions.find((session) => session.id === sessionId);

    if (
      !sessionFound ||
      sessionFound.userId !== Number.parseInt(sessionUserId)
    ) {
      return response.sendStatus(401);
    }

    const userFound = users.find((user) => user.id === Number.parseInt(userid));

    if (!userFound) {
      return response.sendStatus(404);
    }

    response.status(200).json(userFound);
  });

app.listen(PORT, HOST, () => {
  console.log(`Listening at ${HOST}:${PORT}`);
});
