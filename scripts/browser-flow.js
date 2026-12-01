async page => {
  const browser = page.context().browser();
  if (!browser) throw new Error("Playwright could not open isolated browser contexts.");
  const contexts = [];
  const authenticators = new Map();
  const origin = new URL(page.url()).origin;
  const linkedOrigin = `http://localhost:${Number(new URL(origin).port) + 1}`;
  const suffix = Date.now().toString(36);
  const aliceHandle = "alice" + suffix;
  const bobHandle = "bobby" + suffix;

  async function makeDevice() {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    contexts.push(context);
    const tab = await context.newPage();
    await tab.goto(origin);
    const cdp = await context.newCDPSession(tab);
    await cdp.send("WebAuthn.enable", { enableUI: false });
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
        hasUserVerification: true, automaticPresenceSimulation: true, isUserVerified: true,
        hasPrf: true, hasHmacSecret: true, defaultBackupEligibility: true, defaultBackupState: true,
      },
    });
    authenticators.set(tab, { cdp, authenticatorId });
    return tab;
  }

  async function waitConnected(tab) {
    const error = tab.locator('.notice[role="alert"]');
    await tab.getByText("Connected", { exact: true }).or(error).first().waitFor({ timeout: 25_000 });
    if (await error.isVisible()) throw new Error(await error.innerText());
  }

  async function signUp(tab, handle) {
    await tab.getByRole("button", { name: "Create an account" }).click();
    await tab.getByLabel("Handle", { exact: true }).fill(handle);
    await tab.getByRole("button", { name: "Create passkey" }).click();
    await waitConnected(tab);
  }

  async function signIn(tab, handle) {
    await tab.getByLabel("Handle", { exact: true }).fill(handle);
    await tab.getByRole("button", { name: "Continue with passkey" }).click();
    await waitConnected(tab);
  }

  const inbox = tab => tab.getByRole("complementary", { name: "Conversations" });
  const received = (tab, text) => tab.getByRole("log").getByText(text, { exact: true }).waitFor();

  async function startChat(tab, handle) {
    await inbox(tab).getByRole("button", { name: "New conversation" }).click();
    await tab.getByLabel("Recipient handle").fill(handle);
    await tab.getByRole("button", { name: "Open conversation" }).click();
    await tab.getByRole("heading", { name: "@" + handle }).waitFor();
  }

  async function send(tab, text) {
    await tab.getByRole("textbox", { name: "Message", exact: true }).fill(text);
    await tab.getByRole("button", { name: "Send message" }).click();
    await received(tab, text);
  }

  async function openThread(tab, handle) {
    await inbox(tab).getByRole("button", { name: new RegExp("@" + handle) }).click();
  }

  try {
    const alice = await makeDevice();
    const bob = await makeDevice();
    await signUp(alice, aliceHandle);
    await signUp(bob, bobHandle);

    await Promise.all([startChat(alice, bobHandle), startChat(bob, aliceHandle)]);
    await Promise.all([send(alice, "Verified live delivery"), send(bob, "Verified reverse delivery")]);
    await Promise.all([received(bob, "Verified live delivery"), received(alice, "Verified reverse delivery")]);
    const secondTab = await bob.context().newPage();
    await secondTab.goto(origin);
    await waitConnected(secondTab);
    await openThread(secondTab, aliceHandle);
    await Promise.all([send(bob, "Concurrent send from the first tab"), send(secondTab, "Concurrent send from the second tab")]);
    await Promise.all([received(alice, "Concurrent send from the first tab"), received(alice, "Concurrent send from the second tab")]);
    await secondTab.close();
    await bob.goto("about:blank");
    await send(alice, "Verified queued delivery");
    await bob.goto(origin);
    await waitConnected(bob);
    await openThread(bob, aliceHandle);
    await received(bob, "Verified queued delivery");
    await send(bob, "Verified reply");
    await received(alice, "Verified reply");
    await alice.setViewportSize({ width: 390, height: 844 });
    await alice.getByRole("button", { name: "Back to conversations" }).click();
    await alice.getByRole("button", { name: "Linked devices" }).click();
    await alice.getByRole("button", { name: "Back", exact: true }).click();
    await inbox(alice).getByRole("heading", { name: "Messages" }).waitFor();
    await alice.setViewportSize({ width: 1280, height: 800 });

    await bob.getByRole("button", { name: "Sign out" }).click();
    await bob.getByRole("heading", { name: "Sign in", exact: true }).waitFor();
    await signIn(bob, bobHandle);
    await bob.getByText("Conversations will appear here.", { exact: true }).waitFor();

    await alice.goto(linkedOrigin);
    await alice.getByRole("heading", { name: "Sign in", exact: true }).waitFor();
    await signIn(alice, aliceHandle);
    await alice.getByText("Conversations will appear here.", { exact: true }).waitFor();
    await startChat(alice, bobHandle);
    await send(alice, "Verified linked-device copy");
    await alice.goto(origin);
    await waitConnected(alice);
    await openThread(alice, bobHandle);
    await received(alice, "Verified linked-device copy");

    await alice.getByRole("button", { name: "Linked devices" }).click();
    const directoryUrl = `**/api/users/${aliceHandle}/devices`;
    const directoryBeforeRevocation = await (await bob.request.get(`${origin}/api/users/${aliceHandle}/devices`)).json();
    await alice.getByRole("button", { name: /^Revoke device / }).click();
    await alice.getByRole("region", { name: "Linked devices" }).getByRole("listitem").nth(1).waitFor({ state: "hidden" });
    await alice.goto(linkedOrigin);
    await alice.getByText("Device inactive", { exact: true }).waitFor({ timeout: 10_000 });
    const revokedIds = directoryBeforeRevocation.devices.map(device => device.deviceId);
    const latest = await (await bob.request.get(`${origin}/api/users/${aliceHandle}/devices`)).json();
    const revoked = revokedIds.find(id => !latest.devices.some(device => device.deviceId === id));
    if (!revoked) throw new Error("The relay did not remove the revoked certificate.");
    const outbound = [];
    let observeReplacement;
    bob.on("websocket", socket => {
      socket.on("framesent", frame => {
        if (typeof frame.payload === "string") {
          const parsed = JSON.parse(frame.payload);
          if (parsed.type === "MSG_SEND") outbound.push(parsed);
        }
      });
      socket.on("framereceived", frame => {
        if (typeof frame.payload !== "string") return;
        const parsed = JSON.parse(frame.payload);
        if (parsed.type === "MSG_DELIVER" && parsed.sender.handle === aliceHandle && parsed.sender.keyVersion === 2) {
          observeReplacement?.();
        }
      });
    });
    await bob.route(directoryUrl, route => route.fulfill({ json: directoryBeforeRevocation }));
    await bob.reload();
    await waitConnected(bob);
    await startChat(bob, aliceHandle);
    await send(bob, "Current registry overrides a stale relay");
    if (outbound.length !== 1 || outbound[0].envelopes.some(item => item.targetDeviceId === revoked)) {
      throw new Error("A revoked device was included in the send.");
    }
    await bob.unroute(directoryUrl);
    await bob.route(directoryUrl, route => route.fulfill({ json: {
      devices: directoryBeforeRevocation.devices.filter(device => device.deviceId === revoked), revocations: [],
    } }));
    await bob.getByRole("textbox", { name: "Message", exact: true }).fill("Stale and incomplete directory");
    await bob.getByRole("button", { name: "Send message" }).click();
    await bob.getByText(/Sending is paused/).waitFor();
    if (outbound.length !== 1) throw new Error("The client sent with an incomplete authorized roster.");
    await bob.unroute(directoryUrl);
    await alice.goto(origin);
    await waitConnected(alice);
    await openThread(alice, bobHandle);
    await alice.getByRole("button", { name: "Verify contact" }).click();
    const qr = alice.getByRole("img", { name: "Contact verification QR code" });
    await qr.waitFor();
    const qrData = (await qr.getAttribute("src")).split(",")[1];
    await bob.getByRole("button", { name: "Verify contact" }).click();
    await bob.getByLabel("Contact’s QR image").setInputFiles({
      name: "contact.png", mimeType: "image/png", buffer: Buffer.from(qrData, "base64"),
    });
    await bob.getByText("The QR code matches.", { exact: true }).waitFor();
    await bob.getByRole("button", { name: "Confirm contact identity" }).click();
    await bob.getByText("Verified", { exact: true }).waitFor();
    await bob.getByRole("button", { name: "Close", exact: true }).click();

    await alice.getByRole("button", { name: "Linked devices" }).click();
    await alice.getByRole("button", { name: "Generate recovery code" }).click();
    const recovery = await alice.locator(".security-details .security-code").innerText();
    await alice.getByRole("button", { name: "I saved it. Activate recovery code" }).click();
    await alice.getByText(/Recovery code activated/).waitFor();
    await alice.getByRole("button", { name: "Sign out" }).click();
    await alice.getByRole("heading", { name: "Sign in", exact: true }).waitFor();
    await alice.getByRole("button", { name: "Recover account" }).click();
    await alice.getByLabel("Handle", { exact: true }).fill(aliceHandle);
    await alice.getByLabel("Recovery code", { exact: true }).fill("a".repeat(43));
    await alice.getByRole("button", { name: "Create replacement passkey" }).click();
    const badCode = alice.locator(".auth-form .notice");
    await badCode.waitFor({ timeout: 7000 });
    if (!/Enter the complete|does not match/.test(await badCode.innerText())) throw new Error(await badCode.innerText());
    const { cdp, authenticatorId } = authenticators.get(alice);
    const original = (await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials;
    const recoveryUrl = "**/api/recovery";
    await alice.route(recoveryUrl, route => route.abort());
    await alice.getByLabel("Recovery code", { exact: true }).fill(recovery);
    await alice.getByRole("button", { name: "Create replacement passkey" }).click();
    await alice.getByText("The registry did not confirm the new identity.", { exact: true }).waitFor();
    const staged = (await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials;
    if (original.length !== 1 || staged.length !== 2 ||
      !staged.some(item => item.credentialId === original[0].credentialId && item.userHandle === original[0].userHandle)) {
      throw new Error("An unconfirmed recovery replaced the current passkey.");
    }
    await cdp.send("WebAuthn.removeCredential", {
      authenticatorId, credentialId: staged.find(item => item.credentialId !== original[0].credentialId).credentialId,
    });
    await alice.unroute(recoveryUrl);
    await alice.route(recoveryUrl, async route => {
      const response = await route.fetch();
      if (!response.ok()) return route.fulfill({ response });
      await route.abort();
    });
    await alice.getByRole("button", { name: "Create replacement passkey" }).click();
    await waitConnected(alice);
    await alice.unroute(recoveryUrl);
    await alice.getByText("Conversations will appear here.", { exact: true }).waitFor();
    await bob.getByRole("textbox", { name: "Message", exact: true }).fill("Identity change must pause this send");
    await bob.getByRole("button", { name: "Send message" }).click();
    await bob.getByText(/The contact safety number changed/).waitFor();
    await startChat(alice, bobHandle);
    const replacementEnvelope = new Promise(resolve => { observeReplacement = resolve; });
    await send(alice, "Unverified replacement is held back");
    await Promise.race([
      replacementEnvelope,
      new Promise((_, reject) => setTimeout(() => reject(new Error("The relay did not deliver the replacement envelope.")), 3000)),
    ]);
    await bob.getByRole("log").getByText("Unverified replacement is held back", { exact: true })
      .waitFor({ state: "visible", timeout: 1000 }).then(
        () => { throw new Error("A message from an unverified replacement key was rendered."); },
        error => { if (error.name !== "TimeoutError") throw error; },
      );
    await alice.getByRole("button", { name: "Verify contact" }).click();
    const freshNumber = await alice.getByLabel("Your safety number").innerText();
    await bob.getByRole("button", { name: "Verify contact" }).click();
    await bob.getByText(/This contact’s safety number changed/).waitFor();
    await bob.getByLabel("Contact’s safety number").fill(freshNumber);
    await bob.getByRole("button", { name: "Confirm contact identity" }).click();
    await bob.getByText("Verified", { exact: true }).waitFor();
    await bob.getByRole("button", { name: "Close", exact: true }).click();
    await send(bob, "Verified replacement identity");
    await received(alice, "Verified replacement identity");
    await send(alice, "Verified inbound replacement identity");
    await received(bob, "Verified inbound replacement identity");
    return "Passed signup, concurrent and offline Olm delivery, multi-tab sending, revocation, stale relay rejection, QR verification, interrupted passkey recovery, and explicit identity re-verification.";
  } finally {
    await Promise.all(contexts.map(context => context.close()));
  }
}
