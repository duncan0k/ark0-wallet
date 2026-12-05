// Receiving addresses come from the core's latest answer.
import { useEffect, useRef, useState } from 'preact/hooks';
import { codeOf, core, type Overview, type V2NewAddress, type V2Template } from '../api';
import { Button, CopyButton, Mono, Notice, useToast } from '../components';
import { errorText, m } from '../i18n';
import { grouped } from '../format';
import { openFaucet } from './overview';

function templateText(template: V2Template): string {
  const v = m().v2;
  switch (template) {
    case 'c0-pq2': return v.template_c0pq2;
    case 'e4-hybrid3': return v.template_e4hybrid3;
    case 'e2-pq2': return v.template_e2pq2;
  }
}

function ReceivingAddress({ address, faucet }: { address: string; faucet: boolean }) {
  const [svg, setSvg] = useState<string | null>(null);
  const toast = useToast();
  useEffect(() => {
    let current = true;
    core.qrSvg(address).then((result) => {
      if (current) setSvg(result);
    }).catch((err) => {
      if (current) toast(errorText(codeOf(err)), 'bad');
    });
    return () => { current = false; };
  }, [address]);
  const openExplorer = async () => {
    try {
      await core.openPage('address', address);
    } catch (err) {
      toast(errorText(codeOf(err)), 'bad');
    }
  };
  return (
    <>
      <div class="qr">{svg ? <div class="qr-svg" dangerouslySetInnerHTML={{ __html: svg }} /> : <div class="qr-placeholder" />}</div>
      <div data-receiving-address={address}><Mono class="receive-address">{grouped(address)}</Mono></div>
      <div class="row-actions">
        <CopyButton text={address} label size="md" kind="secondary" />
        <Button kind="ghost" icon="external" onClick={openExplorer}>{m().common.explorer}</Button>
        {faucet && <Button kind="ghost" icon="drop" onClick={() => openFaucet(address, toast)}>{m().common.faucet}</Button>}
      </div>
    </>
  );
}

export function Receive({ data, legacy, issueAddress }: {
  data: Overview | null;
  legacy: boolean;
  issueAddress: () => Promise<void>;
}) {
  const v = m().v2;
  const view = data?.v2;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [extra, setExtra] = useState<V2NewAddress | null>(null);
  const issuing = useRef(false);
  const active = useRef(true);
  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);

  const ask = async (e2pq2: boolean) => {
    if (issuing.current) return;
    issuing.current = true;
    setBusy(true);
    setError(null);
    try {
      if (e2pq2) {
        const answer = await core.v2NewAddress(true);
        if (active.current) setExtra(answer);
      } else {
        await issueAddress();
      }
    } catch (err) {
      if (active.current) setError(codeOf(err));
    } finally {
      issuing.current = false;
      if (active.current) setBusy(false);
    }
  };

  const blocked = view?.blocked;
  const blockedKey = blocked ? `blocked_${blocked}` as const : null;
  const address = data?.problem ? null : view?.current_address;
  const template = view?.template;
  return (
    <div class="page narrow">
      <section class="card receive-card" id="current-receiving">
        <h3>{v.receiveTitle}</h3>
        {address && template && <ReceivingAddress key={address} address={address} faucet />}
        {template && !data?.problem && <p class="muted small" data-template={template}>{templateText(template)}</p>}
        {template === 'c0-pq2' && !data?.problem && view?.e4_blocked && <p class="muted small">{v[`e4_${view.e4_blocked}`]}</p>}
        {blockedKey ? <div data-message={`v2.${blockedKey}`}><Notice>{v[blockedKey]}</Notice></div> :
          view && !data?.problem && <>
            {!address && <p class="muted small">{v.noCurrent}</p>}
            <Button id="new-receiving" kind="primary" icon="plus" busy={busy} onClick={() => ask(false)}>{v.newAddress}</Button>
            <p class="muted small">{v.newHint}</p>
          </>}
        <Notice>{v.twoPlaces}</Notice>
        {legacy && <div data-message="v2.loginNote"><Notice tone="warn">{v.loginNote}</Notice></div>}
      </section>
      {view?.e2pq2 && !data?.problem && blocked !== 'rescue_seed' && (
        <section class="card receive-card" id="e2-receiving">
          <h3>{v.e2Title}</h3>
          <p class="muted small">{v.template_e2pq2}</p>
          {extra && <>
            <ReceivingAddress key={extra.address} address={extra.address} faucet={false} />
            <Notice>{v.e2Hint}</Notice>
          </>}
          <Button id="new-e2" icon="plus" busy={busy} onClick={() => ask(true)}>{v.e2New}</Button>
        </section>
      )}
      {error && <div role="alert" data-error={error}><Notice tone="bad">{errorText(error)}</Notice></div>}
      <p class="muted small">{v.oldElsewhere}</p>
    </div>
  );
}

