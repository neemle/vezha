import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { NotificationService } from './notification.service';
import { NotificationChannel, CreateChannelDto, TelegramLinkResponse } from '../models/notification.model';

describe('NotificationService', () => {
  let service: NotificationService;
  let httpTesting: HttpTestingController;

  const mockChannel: NotificationChannel = {
    id: 'ch-1',
    userId: 'user-1',
    type: 'Email',
    configJson: '{"email":"user@example.com"}',
    displayName: null,
    verified: true,
  };

  const mockTelegramLink: TelegramLinkResponse = {
    token: 'abc123',
    expiresAt: '2024-01-01T01:00:00Z',
  };

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });

    service = TestBed.inject(NotificationService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
  });

  it('should create an instance', () => {
    expect(service).toBeTruthy();
  });

  describe('getChannels', () => {
    it('should GET /api/notifications/channels', () => {
      service.getChannels().subscribe((channels) => {
        expect(channels).toEqual([mockChannel]);
      });

      const req = httpTesting.expectOne('/api/notifications/channels');
      expect(req.request.method).toBe('GET');
      req.flush([mockChannel]);
    });

    it('should return empty array when no channels', () => {
      service.getChannels().subscribe((channels) => {
        expect(channels).toEqual([]);
      });

      const req = httpTesting.expectOne('/api/notifications/channels');
      req.flush([]);
    });
  });

  describe('createChannel', () => {
    it('should POST to /api/notifications/channels', () => {
      const dto: CreateChannelDto = { type: 'Email', configJson: '{"email":"test@example.com"}' };

      service.createChannel(dto).subscribe((channel) => {
        expect(channel).toEqual(mockChannel);
      });

      const req = httpTesting.expectOne('/api/notifications/channels');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual(dto);
      req.flush(mockChannel);
    });
  });

  describe('updateDisplayName', () => {
    it('should PUT to /api/notifications/channels/:id/display-name', () => {
      service.updateDisplayName('ch-1', 'My Alias').subscribe((channel) => {
        expect(channel).toEqual(mockChannel);
      });

      const req = httpTesting.expectOne('/api/notifications/channels/ch-1/display-name');
      expect(req.request.method).toBe('PUT');
      expect(req.request.body).toEqual({ displayName: 'My Alias' });
      req.flush(mockChannel);
    });
  });

  describe('deleteChannel', () => {
    it('should DELETE /api/notifications/channels/:id', () => {
      service.deleteChannel('ch-1').subscribe();

      const req = httpTesting.expectOne('/api/notifications/channels/ch-1');
      expect(req.request.method).toBe('DELETE');
      req.flush(null);
    });
  });

  describe('generateTelegramLink', () => {
    it('should POST to /api/notifications/telegram/link', () => {
      service.generateTelegramLink().subscribe((response) => {
        expect(response).toEqual(mockTelegramLink);
      });

      const req = httpTesting.expectOne('/api/notifications/telegram/link');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual({});
      req.flush(mockTelegramLink);
    });
  });
});
