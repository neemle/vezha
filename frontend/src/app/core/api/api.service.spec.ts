import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { HttpParams, provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ApiService } from './api.service';

describe('ApiService', () => {
  let service: ApiService;
  let httpTesting: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
        ApiService,
      ],
    });

    service = TestBed.inject(ApiService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
  });

  it('should create an instance', () => {
    expect(service).toBeTruthy();
  });

  describe('get', () => {
    it('should make a GET request to the given URL', () => {
      service.get<string[]>('/api/test').subscribe((result) => {
        expect(result).toEqual(['a', 'b']);
      });

      const req = httpTesting.expectOne('/api/test');
      expect(req.request.method).toBe('GET');
      req.flush(['a', 'b']);
    });

    it('should pass HttpParams when provided', () => {
      const params = new HttpParams().set('page', '1').set('size', '10');

      service.get<string[]>('/api/test', params).subscribe();

      const req = httpTesting.expectOne((r) => r.url === '/api/test');
      expect(req.request.params.get('page')).toBe('1');
      expect(req.request.params.get('size')).toBe('10');
      req.flush([]);
    });

    it('should make GET request without params when not provided', () => {
      service.get<string>('/api/test').subscribe();

      const req = httpTesting.expectOne('/api/test');
      expect(req.request.params.keys().length).toBe(0);
      req.flush('ok');
    });
  });

  describe('post', () => {
    it('should make a POST request with the given body', () => {
      const body = { name: 'test' };

      service.post<{ id: string }>('/api/test', body).subscribe((result) => {
        expect(result.id).toBe('123');
      });

      const req = httpTesting.expectOne('/api/test');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual(body);
      req.flush({ id: '123' });
    });
  });

  describe('put', () => {
    it('should make a PUT request with the given body', () => {
      const body = { name: 'updated' };

      service.put<{ id: string }>('/api/test/1', body).subscribe((result) => {
        expect(result.id).toBe('1');
      });

      const req = httpTesting.expectOne('/api/test/1');
      expect(req.request.method).toBe('PUT');
      expect(req.request.body).toEqual(body);
      req.flush({ id: '1' });
    });
  });

  describe('delete', () => {
    it('should make a DELETE request', () => {
      service.delete<void>('/api/test/1').subscribe();

      const req = httpTesting.expectOne('/api/test/1');
      expect(req.request.method).toBe('DELETE');
      req.flush(null);
    });
  });
});
