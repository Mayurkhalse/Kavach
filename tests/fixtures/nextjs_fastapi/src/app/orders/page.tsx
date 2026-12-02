"use client";
import React, { useEffect, useState } from "react";
import { fetchOrders } from "../../lib/api";

export function OrdersPage() {
  const [orders, setOrders] = useState([]);

  useEffect(() => {
    fetchOrders().then(setOrders);
  }, []);

  const removeItem = (id: string) => {
    return fetch(`/api/items/${id}`, { method: "DELETE" });
  };

  return (
    <div>
      <h1>Orders</h1>
      <button onClick={() => removeItem("42")}>Delete</button>
    </div>
  );
}
