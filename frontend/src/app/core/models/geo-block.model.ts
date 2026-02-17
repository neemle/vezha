export interface GeoBlock {
  id: string;
  userId: string;
  level: string;
  code: string;
  createdAt: string;
}

export interface CreateGeoBlockDto {
  userId: string;
  level: string;
  code: string;
}
