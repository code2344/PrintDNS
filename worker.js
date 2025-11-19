export default {
  async fetch(request) {
    const url = new URL(request.url);

    // Respond to DoH POST and GET
    if (url.pathname === "/dns-query") {
      const contentType = request.headers.get("content-type") || "";

      // Decode DNS message
      const body = contentType.includes("application/dns-message")
        ? await request.arrayBuffer()
        : null;

      if (!body) {
        return new Response("Invalid DNS message", { status: 400 });
      }

      // Parse DNS message just to read the qname
      const qname = extractQName(new Uint8Array(body));

      // ★ Override rule ★
      if (qname === "print.friends.tas.edu.au") {
        const response = makeARecordResponse(body, "172.17.15.182");
        return new Response(response, {
          headers: { "content-type": "application/dns-message" }
        });
      }

      // Forward everything else to Cloudflare DNS
      const res = await fetch("https://1.1.1.1/dns-query", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body,
      });

      return new Response(res.body, {
        headers: { "content-type": "application/dns-message" },
      });
    }

    return new Response("OK. Send DNS queries to /dns-query.");
  }
};

// Extract queried hostname
function extractQName(msg) {
  let idx = 12; // Start of question section
  let labels = [];

  while (msg[idx] !== 0) {
    const len = msg[idx];
    let label = "";
    for (let i = 1; i <= len; i++) {
      label += String.fromCharCode(msg[idx + i]);
    }
    labels.push(label);
    idx += len + 1;
  }
  return labels.join(".");
}

// Build DNS response
function makeARecordResponse(queryBuf, ip) {
  const q = new Uint8Array(queryBuf);
  const response = new Uint8Array(q.length + 16);

  response.set(q);

  // Set response flags
  response[2] |= 0x80; // QR = response
  response[3] |= 0x00;

  // ANCOUNT = 1
  response[6] = 0;
  response[7] = 1;

  let offset = q.length;

  // Pointer to question (0xc00c)
  response[offset++] = 0xc0;
  response[offset++] = 0x0c;

  // Type A
  response[offset++] = 0x00;
  response[offset++] = 0x01;

  // Class IN
  response[offset++] = 0x00;
  response[offset++] = 0x01;

  // TTL = 60 seconds
  response[offset++] = 0x00;
  response[offset++] = 0x00;
  response[offset++] = 0x00;
  response[offset++] = 0x3c;

  // RDLENGTH = 4
  response[offset++] = 0x00;
  response[offset++] = 0x04;

  // IP address
  ip.split(".").forEach(octet => {
    response[offset++] = parseInt(octet);
  });

  return response.buffer;
}
