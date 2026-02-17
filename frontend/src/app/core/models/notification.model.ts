export interface NotificationChannel {
  id: string;
  userId: string;
  type: string;
  configJson: string | null;
  verified: boolean;
}

export interface CreateChannelDto {
  type: string;
  configJson?: string;
}

export interface TelegramLinkResponse {
  token: string;
  expiresAt: string;
}
