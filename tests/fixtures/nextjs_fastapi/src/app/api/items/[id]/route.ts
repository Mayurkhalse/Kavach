import { NextResponse } from "next/server";

export async function GET(request, context) {
  return NextResponse.json({ id: context.params.id });
}

export async function DELETE(request, context) {
  return NextResponse.json({ deleted: context.params.id });
}
