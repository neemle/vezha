import { ChannelKindSpec, decodeChannelCatalog } from '../models/channel-kind-catalog';
import { ClusterChannel } from '../models/notification-channel.model';
import { apiChannel, catalogWire } from '../../features/notification-channels/testing/channel-fixtures.testing';
import { destinationChanged, initialFormValues, validateForm } from './channel-form';

/**
 * VEZHA-208 S7c-2 QA: the destination rule and the name limit, from the survivors of the first round of QA plants
 * (an address is any value with `://`, not only https; the name limit counts the trimmed name).
 */
describe('QA: the pure form rules', () => {
  const limits = decodeChannelCatalog(catalogWire())!.limits;
  const kind: ChannelKindSpec = {
    kind: 'k', label: 'K', icon: 'notification', docsUrl: null, help: false,
    fields: [
      { name: 'server', secret: false, required: false, input: 'url' },
      { name: 'token', secret: true, required: true, input: 'password' },
    ],
  };
  const stored = (server?: string): ClusterChannel => ({
    ...apiChannel('slack'), kind: 'k', config: { ...(server === undefined ? {} : { server }), token: '********' },
  });
  const typed = (existing: ClusterChannel, server: string) => {
    const form = initialFormValues(kind, existing, limits);
    form.values['server'] = server;
    return form;
  };

  it('a destination that is not https still counts as an address by the server\'s rule (any value with ://)', () => {
    for (const [before, after] of [
      ['ftp://a.example', 'ftp://b.example'], ['http://a.example', 'http://b.example'], ['a.example', 'ftp://b.example'], ['ftp://a.example', 'b.example'],
    ]) {
      const e = stored(before);
      expect(destinationChanged(kind, e, typed(e, after)), `${before} -> ${after}`).toBe(true);
    }
  });

  it('a value that is not an address (no ://) never moves the destination, an unchanged address does not either', () => {
    const e = stored('abc');
    expect(destinationChanged(kind, e, typed(e, 'abd'))).toBe(false);
    const f = stored('ftp://a.example');
    expect(destinationChanged(kind, f, typed(f, 'ftp://a.example'))).toBe(false);
    expect(destinationChanged(kind, f, typed(f, '  ftp://a.example  '))).toBe(false); // padding is trimmed
  });

  it('the name limit is the trimmed length: the limit plus padding passes, one more character fails', () => {
    const e = stored('https://a.example');
    const form = typed(e, 'https://a.example');
    form.values['token'] = '';
    form.displayName = ' '.repeat(5) + 'n'.repeat(limits.nameMaxLength) + ' '.repeat(5);
    expect(validateForm(kind, e, form, limits).displayName).toBeNull();
    form.displayName = 'n'.repeat(limits.nameMaxLength + 1);
    expect(validateForm(kind, e, form, limits).displayName?.key).toBe('channels.rule.tooLong');
  });
});
