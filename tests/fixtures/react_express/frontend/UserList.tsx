import React, { useEffect, useState } from "react";

export function UserList() {
  const [users, setUsers] = useState([]);

  useEffect(() => {
    fetch("/api/users").then((r) => r.json()).then(setUsers);
  }, []);

  const saveUser = (id) => {
    return fetch(`/api/users/${id}`, { method: "POST" });
  };

  return (
    <div>
      <h1>Users</h1>
      <button onClick={() => saveUser(1)}>Save</button>
    </div>
  );
}
