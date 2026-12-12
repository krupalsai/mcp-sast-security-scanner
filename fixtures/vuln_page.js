// Deliberately vulnerable JS fixture — scanner must catch these lines.
const apiKey = "sk-live-abcdef1234567890";

function showComment(comment) {
  document.getElementById("box").innerHTML = comment;
}

function findUser(db, id) {
  return db.query(`SELECT * FROM users WHERE id = ${id}`);
}

function loadRemote(targetUrl) {
  return fetch(targetUrl);
}
