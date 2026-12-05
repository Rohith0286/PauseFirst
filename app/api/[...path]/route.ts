import { handleApi } from "../../../lib/fraud.mjs";

export const dynamic = "force-dynamic";

function run(request: Request) {
  return handleApi(request, process.env as Record<string, string | undefined>);
}

export async function GET(request: Request) {
  return run(request);
}

export async function POST(request: Request) {
  return run(request);
}
