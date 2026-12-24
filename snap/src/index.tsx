import type { OnHomePageHandler, OnTransactionHandler, OnUserInputHandler } from '@metamask/snaps-sdk';
import { SeverityLevel, UserInputEventType } from '@metamask/snaps-sdk';
import { Address, Banner, Box, Button, Field, Form, Heading, Input, Text } from '@metamask/snaps-sdk/jsx';
import { accountNumber, check, ledgerUrl, type Settings } from './check';

// The settings aren't secret, and reading encrypted state would ask for the password whenever the
// wallet is locked, so they are stored unencrypted. Nothing else is ever stored.
async function load(): Promise<Settings | null> {
  const s = (await snap.request({ method: 'snap_getState', params: { encrypted: false } })) as Partial<Settings> | null;
  try {
    return s?.ledger ? { ledger: ledgerUrl(s.ledger), account: accountNumber(s.account ?? '') } : null;
  } catch {
    return null;
  }
}

export const onTransaction: OnTransactionHandler = async ({ transaction }) => {
  const settings = await load();
  if (!settings) return { content: <Text>No ledger is set, so nothing was checked. Open this Snap in MetaMask to set one.</Text> };
  const { hold, notes } = await check(settings, transaction);
  const host = new URL(settings.ledger).host;
  if (!hold) return { content: <Box>{notes.map((n) => <Text>{n}</Text>)}<Text color="muted">{`Ledger: ${host}`}</Text></Box> };
  return {
    severity: SeverityLevel.Critical,
    content: (
      <Box>
        <Banner title="DON'T TRUST this address" severity="danger">
          <Text>A Zeptoverse ledger has held a transfer to it. Do not send until you have checked who it belongs to.</Text>
        </Banner>
        <Address address={hold.address as `0x${string}`} />
        <Box>{(hold.reasons.length ? hold.reasons : ['The ledger gave no reason.']).map((r) => <Text>{r}</Text>)}</Box>
        <Box>{notes.map((n) => <Text>{n}</Text>)}</Box>
        <Text color="muted">{`Ledger: ${host}`}</Text>
      </Box>
    ),
  };
};

const Home = ({ settings, message }: { settings: Partial<Settings> | null; message?: string }) => (
  <Box>
    <Heading>Zeptoverse Warnings</Heading>
    <Text>Before you send, this Snap asks your ledger if it has held a transfer to that address. It never sees your keys, and never tells the ledger who you are paying.</Text>
    <Form name="settings">
      <Field label="Ledger address (https only)"><Input name="ledger" placeholder="https://ledger.example.com" value={settings?.ledger ?? ''} /></Field>
      <Field label="Your account id (optional)"><Input name="account" placeholder="found from your wallet address" value={settings?.account ?? ''} /></Field>
      <Button name="save" type="submit">Save</Button>
    </Form>
    {message ? <Text>{message}</Text> : null}
  </Box>
);

export const onHomePage: OnHomePageHandler = async () => ({ content: <Home settings={await load()} /> });

export const onUserInput: OnUserInputHandler = async ({ id, event }) => {
  if (event.type !== UserInputEventType.FormSubmitEvent || event.name !== 'settings') return;
  const typed = { ledger: String(event.value.ledger ?? ''), account: String(event.value.account ?? '') };
  let message: string;
  let shown: Partial<Settings> = typed;
  try {
    const account = accountNumber(typed.account);
    const settings = { ledger: ledgerUrl(typed.ledger), ...(account ? { account } : {}) };
    await snap.request({ method: 'snap_setState', params: { encrypted: false, value: settings } });
    shown = settings;
    message = 'Saved.';
  } catch (e) {
    message = `Not saved. ${(e as Error).message}`;
  }
  await snap.request({ method: 'snap_updateInterface', params: { id, ui: <Home settings={shown} message={message} /> } });
};
