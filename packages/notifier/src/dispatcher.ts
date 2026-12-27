import { sanitizeNotifySummary, type NotifySummary } from '@synodx/protocol';
import type { NotificationResult, NotifierChannel } from './types.js';

export class NotificationDispatcher {
  private readonly channels: NotifierChannel[];

  constructor(channels: NotifierChannel[]) {
    this.channels = [...channels];
  }

  async dispatch(rawSummary: NotifySummary): Promise<NotificationResult[]> {
    const clean = sanitizeNotifySummary(rawSummary);
    return Promise.all(
      this.channels.map(async (channel) => {
        try {
          return await channel.send(clean);
        } catch (err) {
          return { channel: channel.name, ok: false, error: err instanceof Error ? err.message : 'channel_error' };
        }
      }),
    );
  }
}
