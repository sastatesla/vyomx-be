from typing import List, Optional
from datetime import datetime
from pydantic import BaseModel


class FormInputResponse(BaseModel):
    id: str
    name: str
    input_type: str
    value: Optional[str] = None
    is_required: bool


class DiscoveredFormResponse(BaseModel):
    id: str
    action: str
    method: str
    enctype: str
    has_file_upload: bool
    inputs: List[FormInputResponse] = []


class DiscoveredPageResponse(BaseModel):
    id: str
    url: str
    status_code: Optional[int]
    title: Optional[str]
    depth: int
    is_login_page: bool
    is_admin_page: bool
    has_forms: bool
    created_at: datetime
    forms: List[DiscoveredFormResponse] = []


class EndpointParameterResponse(BaseModel):
    id: str
    name: str
    location: str
    sample_value: Optional[str]


class DiscoveredEndpointResponse(BaseModel):
    id: str
    url: str
    method: str
    endpoint_type: str
    status_code: Optional[int]
    requires_auth: bool
    content_type: Optional[str]
    created_at: datetime
    parameters: List[EndpointParameterResponse] = []
