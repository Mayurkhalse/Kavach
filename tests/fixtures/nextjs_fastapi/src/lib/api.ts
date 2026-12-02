export async function fetchOrders() {
  return fetch("/api/py/orders").then((r) => r.json());
}

export async function fetchDynamic(resource: string) {
  return fetch(`/api/${resource}/latest`).then((r) => r.json());
}
