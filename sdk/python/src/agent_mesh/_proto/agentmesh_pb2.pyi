from google.protobuf import duration_pb2 as _duration_pb2
from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from typing import ClassVar as _ClassVar, Iterable as _Iterable, Mapping as _Mapping, Optional as _Optional, Union as _Union

ACP_EVENT_KIND_PERMISSION_REQUESTED: ACPEventKind
ACP_EVENT_KIND_PERMISSION_RESOLVED: ACPEventKind
ACP_EVENT_KIND_PROMPT_RESULT: ACPEventKind
ACP_EVENT_KIND_SESSION_UPDATE: ACPEventKind
ACP_EVENT_KIND_STATUS_CHANGED: ACPEventKind
ACP_EVENT_KIND_STDERR: ACPEventKind
ACP_EVENT_KIND_UNSPECIFIED: ACPEventKind
ACP_EVENT_KIND_USER_PROMPT: ACPEventKind
ACP_SESSION_STATUS_ERROR: ACPSessionStatus
ACP_SESSION_STATUS_EXITED: ACPSessionStatus
ACP_SESSION_STATUS_IDLE: ACPSessionStatus
ACP_SESSION_STATUS_RUNNING: ACPSessionStatus
ACP_SESSION_STATUS_STARTING: ACPSessionStatus
ACP_SESSION_STATUS_UNSPECIFIED: ACPSessionStatus
ACP_SESSION_STATUS_WAITING_PERMISSION: ACPSessionStatus
DESCRIPTOR: _descriptor.FileDescriptor
EGRESS_MODE_HTTP: EgressMode
EGRESS_MODE_TCP: EgressMode
ENROLLMENT_STATUS_APPROVED: EnrollmentStatus
ENROLLMENT_STATUS_PENDING: EnrollmentStatus
ENROLLMENT_STATUS_REJECTED: EnrollmentStatus
ENROLLMENT_STATUS_UNSPECIFIED: EnrollmentStatus
GATEWAY_MODE_BOTH: GatewayMode
GATEWAY_MODE_MESH: GatewayMode
GATEWAY_MODE_OFFLINE: GatewayMode
GATEWAY_MODE_PUBLIC: GatewayMode
GATEWAY_MODE_UNSPECIFIED: GatewayMode
INGRESS_AUTH_MODE_EDGE: IngressAuthMode
INGRESS_AUTH_MODE_PASSTHROUGH: IngressAuthMode
INGRESS_AUTH_MODE_UNSPECIFIED: IngressAuthMode
RESPONSE_INSPECTION_BUFFERED: ResponseInspection
RESPONSE_INSPECTION_REQUEST_ONLY: ResponseInspection
ROUTE_PREFERENCE_MESH_FIRST: RoutePreference
ROUTE_PREFERENCE_PUBLIC_FIRST: RoutePreference
ROUTE_PREFERENCE_UNSPECIFIED: RoutePreference
SERVICE_TYPE_A2A: ServiceType
SERVICE_TYPE_ACP: ServiceType
SERVICE_TYPE_EGRESS: ServiceType
SERVICE_TYPE_INFERENCE: ServiceType
SERVICE_TYPE_MCP: ServiceType
SERVICE_TYPE_UNSPECIFIED: ServiceType

class ACPAgentInfo(_message.Message):
    __slots__ = ["args", "command", "detected", "id", "name", "supports_http_mcp", "version"]
    ARGS_FIELD_NUMBER: _ClassVar[int]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    DETECTED_FIELD_NUMBER: _ClassVar[int]
    ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    SUPPORTS_HTTP_MCP_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    args: _containers.RepeatedScalarFieldContainer[str]
    command: str
    detected: bool
    id: str
    name: str
    supports_http_mcp: bool
    version: str
    def __init__(self, id: _Optional[str] = ..., name: _Optional[str] = ..., command: _Optional[str] = ..., args: _Optional[_Iterable[str]] = ..., detected: bool = ..., version: _Optional[str] = ..., supports_http_mcp: bool = ...) -> None: ...

class ACPAttachAck(_message.Message):
    __slots__ = ["has_more", "initialize_result_json", "replayed_through_seq", "session", "session_new_result_json"]
    HAS_MORE_FIELD_NUMBER: _ClassVar[int]
    INITIALIZE_RESULT_JSON_FIELD_NUMBER: _ClassVar[int]
    REPLAYED_THROUGH_SEQ_FIELD_NUMBER: _ClassVar[int]
    SESSION_FIELD_NUMBER: _ClassVar[int]
    SESSION_NEW_RESULT_JSON_FIELD_NUMBER: _ClassVar[int]
    has_more: bool
    initialize_result_json: str
    replayed_through_seq: int
    session: ACPSessionSummary
    session_new_result_json: str
    def __init__(self, session: _Optional[_Union[ACPSessionSummary, _Mapping]] = ..., replayed_through_seq: _Optional[int] = ..., has_more: bool = ..., initialize_result_json: _Optional[str] = ..., session_new_result_json: _Optional[str] = ...) -> None: ...

class ACPAttachRequest(_message.Message):
    __slots__ = ["after_seq", "pair_code", "session_id"]
    AFTER_SEQ_FIELD_NUMBER: _ClassVar[int]
    PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    after_seq: int
    pair_code: str
    session_id: str
    def __init__(self, session_id: _Optional[str] = ..., after_seq: _Optional[int] = ..., pair_code: _Optional[str] = ...) -> None: ...

class ACPCancelTurnRequest(_message.Message):
    __slots__ = ["pair_code", "session_id"]
    PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    pair_code: str
    session_id: str
    def __init__(self, session_id: _Optional[str] = ..., pair_code: _Optional[str] = ...) -> None: ...

class ACPCloseSessionRequest(_message.Message):
    __slots__ = ["pair_code", "session_id"]
    PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    pair_code: str
    session_id: str
    def __init__(self, session_id: _Optional[str] = ..., pair_code: _Optional[str] = ...) -> None: ...

class ACPCreateSessionRequest(_message.Message):
    __slots__ = ["agent_id", "cwd", "gateway_mode", "pair_code", "pinned_model", "pinned_provider", "title"]
    AGENT_ID_FIELD_NUMBER: _ClassVar[int]
    CWD_FIELD_NUMBER: _ClassVar[int]
    GATEWAY_MODE_FIELD_NUMBER: _ClassVar[int]
    PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    PINNED_MODEL_FIELD_NUMBER: _ClassVar[int]
    PINNED_PROVIDER_FIELD_NUMBER: _ClassVar[int]
    TITLE_FIELD_NUMBER: _ClassVar[int]
    agent_id: str
    cwd: str
    gateway_mode: GatewayMode
    pair_code: str
    pinned_model: str
    pinned_provider: str
    title: str
    def __init__(self, agent_id: _Optional[str] = ..., cwd: _Optional[str] = ..., title: _Optional[str] = ..., gateway_mode: _Optional[_Union[GatewayMode, str]] = ..., pinned_provider: _Optional[str] = ..., pinned_model: _Optional[str] = ..., pair_code: _Optional[str] = ...) -> None: ...

class ACPCreateSessionResponse(_message.Message):
    __slots__ = ["initialize_result_json", "session", "session_new_result_json"]
    INITIALIZE_RESULT_JSON_FIELD_NUMBER: _ClassVar[int]
    SESSION_FIELD_NUMBER: _ClassVar[int]
    SESSION_NEW_RESULT_JSON_FIELD_NUMBER: _ClassVar[int]
    initialize_result_json: str
    session: ACPSessionSummary
    session_new_result_json: str
    def __init__(self, session: _Optional[_Union[ACPSessionSummary, _Mapping]] = ..., initialize_result_json: _Optional[str] = ..., session_new_result_json: _Optional[str] = ...) -> None: ...

class ACPError(_message.Message):
    __slots__ = ["code", "message"]
    CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    code: str
    message: str
    def __init__(self, code: _Optional[str] = ..., message: _Optional[str] = ...) -> None: ...

class ACPEvent(_message.Message):
    __slots__ = ["event_time", "jsonrpc_payload", "kind", "permission", "resolved_cancelled", "resolved_option_id", "seq", "session_id", "status", "stderr_line"]
    EVENT_TIME_FIELD_NUMBER: _ClassVar[int]
    JSONRPC_PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    PERMISSION_FIELD_NUMBER: _ClassVar[int]
    RESOLVED_CANCELLED_FIELD_NUMBER: _ClassVar[int]
    RESOLVED_OPTION_ID_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    STDERR_LINE_FIELD_NUMBER: _ClassVar[int]
    event_time: _timestamp_pb2.Timestamp
    jsonrpc_payload: bytes
    kind: ACPEventKind
    permission: ACPPendingPermission
    resolved_cancelled: bool
    resolved_option_id: str
    seq: int
    session_id: str
    status: ACPSessionStatus
    stderr_line: str
    def __init__(self, seq: _Optional[int] = ..., session_id: _Optional[str] = ..., kind: _Optional[_Union[ACPEventKind, str]] = ..., event_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., jsonrpc_payload: _Optional[bytes] = ..., permission: _Optional[_Union[ACPPendingPermission, _Mapping]] = ..., status: _Optional[_Union[ACPSessionStatus, str]] = ..., stderr_line: _Optional[str] = ..., resolved_option_id: _Optional[str] = ..., resolved_cancelled: bool = ...) -> None: ...

class ACPGetInfoRequest(_message.Message):
    __slots__ = []
    def __init__(self) -> None: ...

class ACPGetUsageRequest(_message.Message):
    __slots__ = ["pair_code", "session_id", "window"]
    PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    WINDOW_FIELD_NUMBER: _ClassVar[int]
    pair_code: str
    session_id: str
    window: str
    def __init__(self, session_id: _Optional[str] = ..., window: _Optional[str] = ..., pair_code: _Optional[str] = ...) -> None: ...

class ACPListSessionsResponse(_message.Message):
    __slots__ = ["sessions"]
    SESSIONS_FIELD_NUMBER: _ClassVar[int]
    sessions: _containers.RepeatedCompositeFieldContainer[ACPSessionSummary]
    def __init__(self, sessions: _Optional[_Iterable[_Union[ACPSessionSummary, _Mapping]]] = ...) -> None: ...

class ACPPairRequest(_message.Message):
    __slots__ = ["require_pair_code", "service_name", "session_id", "ttl_seconds", "webapp_url"]
    REQUIRE_PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    SERVICE_NAME_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    TTL_SECONDS_FIELD_NUMBER: _ClassVar[int]
    WEBAPP_URL_FIELD_NUMBER: _ClassVar[int]
    require_pair_code: bool
    service_name: str
    session_id: str
    ttl_seconds: int
    webapp_url: str
    def __init__(self, service_name: _Optional[str] = ..., session_id: _Optional[str] = ..., require_pair_code: bool = ..., ttl_seconds: _Optional[int] = ..., webapp_url: _Optional[str] = ...) -> None: ...

class ACPPairResponse(_message.Message):
    __slots__ = ["control_plane_url", "deep_link_url", "expire_time", "pair_code", "peer_id", "service_name", "session_id"]
    CONTROL_PLANE_URL_FIELD_NUMBER: _ClassVar[int]
    DEEP_LINK_URL_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SERVICE_NAME_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    control_plane_url: str
    deep_link_url: str
    expire_time: _timestamp_pb2.Timestamp
    pair_code: str
    peer_id: str
    service_name: str
    session_id: str
    def __init__(self, service_name: _Optional[str] = ..., peer_id: _Optional[str] = ..., control_plane_url: _Optional[str] = ..., session_id: _Optional[str] = ..., pair_code: _Optional[str] = ..., deep_link_url: _Optional[str] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ACPPendingPermission(_message.Message):
    __slots__ = ["create_time", "options_json", "permission_id", "raw_params_json", "session_id", "title", "tool_call_json"]
    CREATE_TIME_FIELD_NUMBER: _ClassVar[int]
    OPTIONS_JSON_FIELD_NUMBER: _ClassVar[int]
    PERMISSION_ID_FIELD_NUMBER: _ClassVar[int]
    RAW_PARAMS_JSON_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    TITLE_FIELD_NUMBER: _ClassVar[int]
    TOOL_CALL_JSON_FIELD_NUMBER: _ClassVar[int]
    create_time: _timestamp_pb2.Timestamp
    options_json: str
    permission_id: str
    raw_params_json: str
    session_id: str
    title: str
    tool_call_json: str
    def __init__(self, permission_id: _Optional[str] = ..., session_id: _Optional[str] = ..., title: _Optional[str] = ..., tool_call_json: _Optional[str] = ..., options_json: _Optional[str] = ..., create_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., raw_params_json: _Optional[str] = ...) -> None: ...

class ACPPermissionResolved(_message.Message):
    __slots__ = ["cancelled", "option_id", "permission_id", "session_id"]
    CANCELLED_FIELD_NUMBER: _ClassVar[int]
    OPTION_ID_FIELD_NUMBER: _ClassVar[int]
    PERMISSION_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    cancelled: bool
    option_id: str
    permission_id: str
    session_id: str
    def __init__(self, session_id: _Optional[str] = ..., permission_id: _Optional[str] = ..., option_id: _Optional[str] = ..., cancelled: bool = ...) -> None: ...

class ACPPing(_message.Message):
    __slots__ = ["ping_time"]
    PING_TIME_FIELD_NUMBER: _ClassVar[int]
    ping_time: _timestamp_pb2.Timestamp
    def __init__(self, ping_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ACPPong(_message.Message):
    __slots__ = ["pong_time"]
    PONG_TIME_FIELD_NUMBER: _ClassVar[int]
    pong_time: _timestamp_pb2.Timestamp
    def __init__(self, pong_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ACPRPCRequest(_message.Message):
    __slots__ = ["jsonrpc_payload", "pair_code", "request_id", "session_id"]
    JSONRPC_PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    jsonrpc_payload: bytes
    pair_code: str
    request_id: str
    session_id: str
    def __init__(self, request_id: _Optional[str] = ..., session_id: _Optional[str] = ..., jsonrpc_payload: _Optional[bytes] = ..., pair_code: _Optional[str] = ...) -> None: ...

class ACPRPCResponse(_message.Message):
    __slots__ = ["error_message", "jsonrpc_payload", "request_id", "session_id"]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    JSONRPC_PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    error_message: str
    jsonrpc_payload: bytes
    request_id: str
    session_id: str
    def __init__(self, request_id: _Optional[str] = ..., session_id: _Optional[str] = ..., jsonrpc_payload: _Optional[bytes] = ..., error_message: _Optional[str] = ...) -> None: ...

class ACPResolvePermissionRequest(_message.Message):
    __slots__ = ["cancelled", "option_id", "pair_code", "permission_id", "session_id"]
    CANCELLED_FIELD_NUMBER: _ClassVar[int]
    OPTION_ID_FIELD_NUMBER: _ClassVar[int]
    PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    PERMISSION_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    cancelled: bool
    option_id: str
    pair_code: str
    permission_id: str
    session_id: str
    def __init__(self, session_id: _Optional[str] = ..., permission_id: _Optional[str] = ..., option_id: _Optional[str] = ..., cancelled: bool = ..., pair_code: _Optional[str] = ...) -> None: ...

class ACPServeRequest(_message.Message):
    __slots__ = ["agents", "allow_remote_mcp_tools", "dir", "gateway_mode", "ntfy_token_path", "ntfy_url", "require_pair_code", "service_name"]
    AGENTS_FIELD_NUMBER: _ClassVar[int]
    ALLOW_REMOTE_MCP_TOOLS_FIELD_NUMBER: _ClassVar[int]
    DIR_FIELD_NUMBER: _ClassVar[int]
    GATEWAY_MODE_FIELD_NUMBER: _ClassVar[int]
    NTFY_TOKEN_PATH_FIELD_NUMBER: _ClassVar[int]
    NTFY_URL_FIELD_NUMBER: _ClassVar[int]
    REQUIRE_PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    SERVICE_NAME_FIELD_NUMBER: _ClassVar[int]
    agents: _containers.RepeatedScalarFieldContainer[str]
    allow_remote_mcp_tools: bool
    dir: str
    gateway_mode: GatewayMode
    ntfy_token_path: str
    ntfy_url: str
    require_pair_code: bool
    service_name: str
    def __init__(self, service_name: _Optional[str] = ..., dir: _Optional[str] = ..., agents: _Optional[_Iterable[str]] = ..., gateway_mode: _Optional[_Union[GatewayMode, str]] = ..., ntfy_url: _Optional[str] = ..., ntfy_token_path: _Optional[str] = ..., require_pair_code: bool = ..., allow_remote_mcp_tools: bool = ...) -> None: ...

class ACPServeResponse(_message.Message):
    __slots__ = ["info", "peer_id", "service_name"]
    INFO_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SERVICE_NAME_FIELD_NUMBER: _ClassVar[int]
    info: ACPServiceInfoResponse
    peer_id: str
    service_name: str
    def __init__(self, service_name: _Optional[str] = ..., peer_id: _Optional[str] = ..., info: _Optional[_Union[ACPServiceInfoResponse, _Mapping]] = ...) -> None: ...

class ACPServiceInfoResponse(_message.Message):
    __slots__ = ["agents", "allowed_roots", "gateway_mode", "gateway_providers", "hostname", "mesh_models", "pair_code_required", "peer_id", "service_name", "sessions", "workspaces"]
    AGENTS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_ROOTS_FIELD_NUMBER: _ClassVar[int]
    GATEWAY_MODE_FIELD_NUMBER: _ClassVar[int]
    GATEWAY_PROVIDERS_FIELD_NUMBER: _ClassVar[int]
    HOSTNAME_FIELD_NUMBER: _ClassVar[int]
    MESH_MODELS_FIELD_NUMBER: _ClassVar[int]
    PAIR_CODE_REQUIRED_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SERVICE_NAME_FIELD_NUMBER: _ClassVar[int]
    SESSIONS_FIELD_NUMBER: _ClassVar[int]
    WORKSPACES_FIELD_NUMBER: _ClassVar[int]
    agents: _containers.RepeatedCompositeFieldContainer[ACPAgentInfo]
    allowed_roots: _containers.RepeatedScalarFieldContainer[str]
    gateway_mode: GatewayMode
    gateway_providers: _containers.RepeatedScalarFieldContainer[str]
    hostname: str
    mesh_models: _containers.RepeatedScalarFieldContainer[str]
    pair_code_required: bool
    peer_id: str
    service_name: str
    sessions: _containers.RepeatedCompositeFieldContainer[ACPSessionSummary]
    workspaces: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, service_name: _Optional[str] = ..., peer_id: _Optional[str] = ..., hostname: _Optional[str] = ..., agents: _Optional[_Iterable[_Union[ACPAgentInfo, _Mapping]]] = ..., allowed_roots: _Optional[_Iterable[str]] = ..., sessions: _Optional[_Iterable[_Union[ACPSessionSummary, _Mapping]]] = ..., gateway_mode: _Optional[_Union[GatewayMode, str]] = ..., gateway_providers: _Optional[_Iterable[str]] = ..., mesh_models: _Optional[_Iterable[str]] = ..., pair_code_required: bool = ..., workspaces: _Optional[_Iterable[str]] = ...) -> None: ...

class ACPSessionSummary(_message.Message):
    __slots__ = ["acp_session_id", "active_model", "active_provider", "agent_id", "create_time", "cwd", "error_message", "exit_code", "gateway_mode", "last_seq", "pending_permissions", "session_id", "status", "title", "update_time", "wrap_session_id"]
    ACP_SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_MODEL_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_PROVIDER_FIELD_NUMBER: _ClassVar[int]
    AGENT_ID_FIELD_NUMBER: _ClassVar[int]
    CREATE_TIME_FIELD_NUMBER: _ClassVar[int]
    CWD_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    GATEWAY_MODE_FIELD_NUMBER: _ClassVar[int]
    LAST_SEQ_FIELD_NUMBER: _ClassVar[int]
    PENDING_PERMISSIONS_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    TITLE_FIELD_NUMBER: _ClassVar[int]
    UPDATE_TIME_FIELD_NUMBER: _ClassVar[int]
    WRAP_SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    acp_session_id: str
    active_model: str
    active_provider: str
    agent_id: str
    create_time: _timestamp_pb2.Timestamp
    cwd: str
    error_message: str
    exit_code: int
    gateway_mode: GatewayMode
    last_seq: int
    pending_permissions: _containers.RepeatedCompositeFieldContainer[ACPPendingPermission]
    session_id: str
    status: ACPSessionStatus
    title: str
    update_time: _timestamp_pb2.Timestamp
    wrap_session_id: str
    def __init__(self, session_id: _Optional[str] = ..., acp_session_id: _Optional[str] = ..., agent_id: _Optional[str] = ..., cwd: _Optional[str] = ..., title: _Optional[str] = ..., status: _Optional[_Union[ACPSessionStatus, str]] = ..., gateway_mode: _Optional[_Union[GatewayMode, str]] = ..., active_provider: _Optional[str] = ..., active_model: _Optional[str] = ..., last_seq: _Optional[int] = ..., pending_permissions: _Optional[_Iterable[_Union[ACPPendingPermission, _Mapping]]] = ..., create_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., update_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., exit_code: _Optional[int] = ..., error_message: _Optional[str] = ..., wrap_session_id: _Optional[str] = ...) -> None: ...

class ACPSetSessionRouteRequest(_message.Message):
    __slots__ = ["active_model", "active_provider", "clear_override", "mode", "pair_code", "session_id"]
    ACTIVE_MODEL_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_PROVIDER_FIELD_NUMBER: _ClassVar[int]
    CLEAR_OVERRIDE_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    active_model: str
    active_provider: str
    clear_override: bool
    mode: GatewayMode
    pair_code: str
    session_id: str
    def __init__(self, session_id: _Optional[str] = ..., mode: _Optional[_Union[GatewayMode, str]] = ..., active_provider: _Optional[str] = ..., active_model: _Optional[str] = ..., clear_override: bool = ..., pair_code: _Optional[str] = ...) -> None: ...

class ACPStatusResponse(_message.Message):
    __slots__ = ["enabled", "services"]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    SERVICES_FIELD_NUMBER: _ClassVar[int]
    enabled: bool
    services: _containers.RepeatedCompositeFieldContainer[ACPServiceInfoResponse]
    def __init__(self, enabled: bool = ..., services: _Optional[_Iterable[_Union[ACPServiceInfoResponse, _Mapping]]] = ...) -> None: ...

class ACPStreamClientFrame(_message.Message):
    __slots__ = ["attach", "cancel_turn", "close_session", "create_session", "get_info", "get_usage", "pair_code", "ping", "request_id", "resolve_permission", "rpc", "set_route"]
    ATTACH_FIELD_NUMBER: _ClassVar[int]
    CANCEL_TURN_FIELD_NUMBER: _ClassVar[int]
    CLOSE_SESSION_FIELD_NUMBER: _ClassVar[int]
    CREATE_SESSION_FIELD_NUMBER: _ClassVar[int]
    GET_INFO_FIELD_NUMBER: _ClassVar[int]
    GET_USAGE_FIELD_NUMBER: _ClassVar[int]
    PAIR_CODE_FIELD_NUMBER: _ClassVar[int]
    PING_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    RESOLVE_PERMISSION_FIELD_NUMBER: _ClassVar[int]
    RPC_FIELD_NUMBER: _ClassVar[int]
    SET_ROUTE_FIELD_NUMBER: _ClassVar[int]
    attach: ACPAttachRequest
    cancel_turn: ACPCancelTurnRequest
    close_session: ACPCloseSessionRequest
    create_session: ACPCreateSessionRequest
    get_info: ACPGetInfoRequest
    get_usage: ACPGetUsageRequest
    pair_code: str
    ping: ACPPing
    request_id: str
    resolve_permission: ACPResolvePermissionRequest
    rpc: ACPRPCRequest
    set_route: ACPSetSessionRouteRequest
    def __init__(self, request_id: _Optional[str] = ..., pair_code: _Optional[str] = ..., get_info: _Optional[_Union[ACPGetInfoRequest, _Mapping]] = ..., create_session: _Optional[_Union[ACPCreateSessionRequest, _Mapping]] = ..., attach: _Optional[_Union[ACPAttachRequest, _Mapping]] = ..., rpc: _Optional[_Union[ACPRPCRequest, _Mapping]] = ..., resolve_permission: _Optional[_Union[ACPResolvePermissionRequest, _Mapping]] = ..., cancel_turn: _Optional[_Union[ACPCancelTurnRequest, _Mapping]] = ..., close_session: _Optional[_Union[ACPCloseSessionRequest, _Mapping]] = ..., set_route: _Optional[_Union[ACPSetSessionRouteRequest, _Mapping]] = ..., ping: _Optional[_Union[ACPPing, _Mapping]] = ..., get_usage: _Optional[_Union[ACPGetUsageRequest, _Mapping]] = ...) -> None: ...

class ACPStreamServerFrame(_message.Message):
    __slots__ = ["attached", "error", "event", "info", "permission_resolved", "pong", "request_id", "rpc_response", "session_created", "session_updated", "usage"]
    ATTACHED_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    EVENT_FIELD_NUMBER: _ClassVar[int]
    INFO_FIELD_NUMBER: _ClassVar[int]
    PERMISSION_RESOLVED_FIELD_NUMBER: _ClassVar[int]
    PONG_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    RPC_RESPONSE_FIELD_NUMBER: _ClassVar[int]
    SESSION_CREATED_FIELD_NUMBER: _ClassVar[int]
    SESSION_UPDATED_FIELD_NUMBER: _ClassVar[int]
    USAGE_FIELD_NUMBER: _ClassVar[int]
    attached: ACPAttachAck
    error: ACPError
    event: ACPEvent
    info: ACPServiceInfoResponse
    permission_resolved: ACPPermissionResolved
    pong: ACPPong
    request_id: str
    rpc_response: ACPRPCResponse
    session_created: ACPCreateSessionResponse
    session_updated: ACPSessionSummary
    usage: GatewayStatsResponse
    def __init__(self, request_id: _Optional[str] = ..., info: _Optional[_Union[ACPServiceInfoResponse, _Mapping]] = ..., session_created: _Optional[_Union[ACPCreateSessionResponse, _Mapping]] = ..., attached: _Optional[_Union[ACPAttachAck, _Mapping]] = ..., event: _Optional[_Union[ACPEvent, _Mapping]] = ..., rpc_response: _Optional[_Union[ACPRPCResponse, _Mapping]] = ..., permission_resolved: _Optional[_Union[ACPPermissionResolved, _Mapping]] = ..., session_updated: _Optional[_Union[ACPSessionSummary, _Mapping]] = ..., error: _Optional[_Union[ACPError, _Mapping]] = ..., pong: _Optional[_Union[ACPPong, _Mapping]] = ..., usage: _Optional[_Union[GatewayStatsResponse, _Mapping]] = ...) -> None: ...

class AWSAssumeRole(_message.Message):
    __slots__ = ["role_arn", "session_policy"]
    ROLE_ARN_FIELD_NUMBER: _ClassVar[int]
    SESSION_POLICY_FIELD_NUMBER: _ClassVar[int]
    role_arn: str
    session_policy: str
    def __init__(self, role_arn: _Optional[str] = ..., session_policy: _Optional[str] = ...) -> None: ...

class AdminStatusResponse(_message.Message):
    __slots__ = ["active_routers", "bootstrap_tokens", "enrolled_nodes", "enrollment_requests", "node_catalog", "policy", "users"]
    class NodeCatalogEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: NodeServices
        def __init__(self, key: _Optional[str] = ..., value: _Optional[_Union[NodeServices, _Mapping]] = ...) -> None: ...
    ACTIVE_ROUTERS_FIELD_NUMBER: _ClassVar[int]
    BOOTSTRAP_TOKENS_FIELD_NUMBER: _ClassVar[int]
    ENROLLED_NODES_FIELD_NUMBER: _ClassVar[int]
    ENROLLMENT_REQUESTS_FIELD_NUMBER: _ClassVar[int]
    NODE_CATALOG_FIELD_NUMBER: _ClassVar[int]
    POLICY_FIELD_NUMBER: _ClassVar[int]
    USERS_FIELD_NUMBER: _ClassVar[int]
    active_routers: _containers.RepeatedCompositeFieldContainer[RouterLease]
    bootstrap_tokens: _containers.RepeatedCompositeFieldContainer[BootstrapToken]
    enrolled_nodes: _containers.RepeatedCompositeFieldContainer[EnrolledNode]
    enrollment_requests: _containers.RepeatedCompositeFieldContainer[EnrollmentRequest]
    node_catalog: _containers.MessageMap[str, NodeServices]
    policy: PolicyConfig
    users: _containers.RepeatedCompositeFieldContainer[User]
    def __init__(self, users: _Optional[_Iterable[_Union[User, _Mapping]]] = ..., active_routers: _Optional[_Iterable[_Union[RouterLease, _Mapping]]] = ..., enrolled_nodes: _Optional[_Iterable[_Union[EnrolledNode, _Mapping]]] = ..., enrollment_requests: _Optional[_Iterable[_Union[EnrollmentRequest, _Mapping]]] = ..., bootstrap_tokens: _Optional[_Iterable[_Union[BootstrapToken, _Mapping]]] = ..., policy: _Optional[_Union[PolicyConfig, _Mapping]] = ..., node_catalog: _Optional[_Mapping[str, NodeServices]] = ...) -> None: ...

class AuthFrame(_message.Message):
    __slots__ = ["biscuit", "target_service"]
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    TARGET_SERVICE_FIELD_NUMBER: _ClassVar[int]
    biscuit: bytes
    target_service: str
    def __init__(self, biscuit: _Optional[bytes] = ..., target_service: _Optional[str] = ...) -> None: ...

class AuthResponse(_message.Message):
    __slots__ = ["biscuit", "error", "success"]
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    biscuit: bytes
    error: str
    success: bool
    def __init__(self, success: bool = ..., error: _Optional[str] = ..., biscuit: _Optional[bytes] = ...) -> None: ...

class BindWrapSessionPIDRequest(_message.Message):
    __slots__ = ["pid"]
    PID_FIELD_NUMBER: _ClassVar[int]
    pid: int
    def __init__(self, pid: _Optional[int] = ...) -> None: ...

class BootstrapEnrollRequest(_message.Message):
    __slots__ = ["bootstrap_token", "challenge_signature", "challenge_unix_ms", "labels", "peer_id", "public_key", "requested_role"]
    class LabelsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    BOOTSTRAP_TOKEN_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    REQUESTED_ROLE_FIELD_NUMBER: _ClassVar[int]
    bootstrap_token: str
    challenge_signature: bytes
    challenge_unix_ms: int
    labels: _containers.ScalarMap[str, str]
    peer_id: str
    public_key: bytes
    requested_role: str
    def __init__(self, bootstrap_token: _Optional[str] = ..., peer_id: _Optional[str] = ..., public_key: _Optional[bytes] = ..., requested_role: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., challenge_unix_ms: _Optional[int] = ..., challenge_signature: _Optional[bytes] = ...) -> None: ...

class BootstrapEnrollResponse(_message.Message):
    __slots__ = ["biscuit_token", "control_plane_public_key", "error_message", "expire_time", "poll_interval_seconds", "router_addresses", "status"]
    BISCUIT_TOKEN_FIELD_NUMBER: _ClassVar[int]
    CONTROL_PLANE_PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    POLL_INTERVAL_SECONDS_FIELD_NUMBER: _ClassVar[int]
    ROUTER_ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    biscuit_token: bytes
    control_plane_public_key: bytes
    error_message: str
    expire_time: _timestamp_pb2.Timestamp
    poll_interval_seconds: int
    router_addresses: _containers.RepeatedScalarFieldContainer[str]
    status: EnrollmentStatus
    def __init__(self, status: _Optional[_Union[EnrollmentStatus, str]] = ..., biscuit_token: _Optional[bytes] = ..., poll_interval_seconds: _Optional[int] = ..., error_message: _Optional[str] = ..., control_plane_public_key: _Optional[bytes] = ..., router_addresses: _Optional[_Iterable[str]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class BootstrapToken(_message.Message):
    __slots__ = ["autonomous_recovery", "create_time", "description", "ephemeral", "expire_time", "id", "max_usages", "owner_id", "revoke_time", "role", "usages_count"]
    AUTONOMOUS_RECOVERY_FIELD_NUMBER: _ClassVar[int]
    CREATE_TIME_FIELD_NUMBER: _ClassVar[int]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    EPHEMERAL_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    ID_FIELD_NUMBER: _ClassVar[int]
    MAX_USAGES_FIELD_NUMBER: _ClassVar[int]
    OWNER_ID_FIELD_NUMBER: _ClassVar[int]
    REVOKE_TIME_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    USAGES_COUNT_FIELD_NUMBER: _ClassVar[int]
    autonomous_recovery: bool
    create_time: _timestamp_pb2.Timestamp
    description: str
    ephemeral: bool
    expire_time: _timestamp_pb2.Timestamp
    id: str
    max_usages: int
    owner_id: str
    revoke_time: _timestamp_pb2.Timestamp
    role: str
    usages_count: int
    def __init__(self, id: _Optional[str] = ..., role: _Optional[str] = ..., owner_id: _Optional[str] = ..., max_usages: _Optional[int] = ..., usages_count: _Optional[int] = ..., description: _Optional[str] = ..., create_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., revoke_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., autonomous_recovery: bool = ..., ephemeral: bool = ...) -> None: ...

class BootstrapTokenCreateRequest(_message.Message):
    __slots__ = ["autonomous_recovery", "description", "ephemeral", "max_usages", "owner_id", "role", "ttl_hours"]
    AUTONOMOUS_RECOVERY_FIELD_NUMBER: _ClassVar[int]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    EPHEMERAL_FIELD_NUMBER: _ClassVar[int]
    MAX_USAGES_FIELD_NUMBER: _ClassVar[int]
    OWNER_ID_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    TTL_HOURS_FIELD_NUMBER: _ClassVar[int]
    autonomous_recovery: bool
    description: str
    ephemeral: bool
    max_usages: int
    owner_id: str
    role: str
    ttl_hours: int
    def __init__(self, role: _Optional[str] = ..., owner_id: _Optional[str] = ..., ttl_hours: _Optional[int] = ..., max_usages: _Optional[int] = ..., description: _Optional[str] = ..., autonomous_recovery: bool = ..., ephemeral: bool = ...) -> None: ...

class BootstrapTokenCreateResponse(_message.Message):
    __slots__ = ["expire_time", "id", "owner_id", "role", "token"]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    ID_FIELD_NUMBER: _ClassVar[int]
    OWNER_ID_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    expire_time: _timestamp_pb2.Timestamp
    id: str
    owner_id: str
    role: str
    token: str
    def __init__(self, id: _Optional[str] = ..., token: _Optional[str] = ..., role: _Optional[str] = ..., owner_id: _Optional[str] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class BootstrapTokenListResponse(_message.Message):
    __slots__ = ["tokens"]
    TOKENS_FIELD_NUMBER: _ClassVar[int]
    tokens: _containers.RepeatedCompositeFieldContainer[BootstrapToken]
    def __init__(self, tokens: _Optional[_Iterable[_Union[BootstrapToken, _Mapping]]] = ...) -> None: ...

class CommandBackend(_message.Message):
    __slots__ = ["command", "env"]
    class EnvEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    ENV_FIELD_NUMBER: _ClassVar[int]
    command: _containers.RepeatedScalarFieldContainer[str]
    env: _containers.ScalarMap[str, str]
    def __init__(self, command: _Optional[_Iterable[str]] = ..., env: _Optional[_Mapping[str, str]] = ...) -> None: ...

class ControlPlaneInfoResponse(_message.Message):
    __slots__ = ["audience", "banned_peer_ids", "client_id", "directory", "oidc_issuer", "router_addresses", "routers"]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    BANNED_PEER_IDS_FIELD_NUMBER: _ClassVar[int]
    CLIENT_ID_FIELD_NUMBER: _ClassVar[int]
    DIRECTORY_FIELD_NUMBER: _ClassVar[int]
    OIDC_ISSUER_FIELD_NUMBER: _ClassVar[int]
    ROUTERS_FIELD_NUMBER: _ClassVar[int]
    ROUTER_ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    audience: str
    banned_peer_ids: _containers.RepeatedScalarFieldContainer[str]
    client_id: str
    directory: DirectoryParameters
    oidc_issuer: str
    router_addresses: _containers.RepeatedScalarFieldContainer[str]
    routers: _containers.RepeatedCompositeFieldContainer[RouterInfo]
    def __init__(self, oidc_issuer: _Optional[str] = ..., client_id: _Optional[str] = ..., audience: _Optional[str] = ..., router_addresses: _Optional[_Iterable[str]] = ..., banned_peer_ids: _Optional[_Iterable[str]] = ..., routers: _Optional[_Iterable[_Union[RouterInfo, _Mapping]]] = ..., directory: _Optional[_Union[DirectoryParameters, _Mapping]] = ...) -> None: ...

class CreateWrapSessionRequest(_message.Message):
    __slots__ = ["allow_public_override", "client", "cwd", "enable_proxy", "mode", "pid", "pinned_model", "pinned_provider"]
    ALLOW_PUBLIC_OVERRIDE_FIELD_NUMBER: _ClassVar[int]
    CLIENT_FIELD_NUMBER: _ClassVar[int]
    CWD_FIELD_NUMBER: _ClassVar[int]
    ENABLE_PROXY_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    PID_FIELD_NUMBER: _ClassVar[int]
    PINNED_MODEL_FIELD_NUMBER: _ClassVar[int]
    PINNED_PROVIDER_FIELD_NUMBER: _ClassVar[int]
    allow_public_override: bool
    client: str
    cwd: str
    enable_proxy: bool
    mode: GatewayMode
    pid: int
    pinned_model: str
    pinned_provider: str
    def __init__(self, client: _Optional[str] = ..., cwd: _Optional[str] = ..., pid: _Optional[int] = ..., mode: _Optional[_Union[GatewayMode, str]] = ..., pinned_provider: _Optional[str] = ..., pinned_model: _Optional[str] = ..., enable_proxy: bool = ..., allow_public_override: bool = ...) -> None: ...

class CreateWrapSessionResponse(_message.Message):
    __slots__ = ["effective_mode", "expire_time", "llm_token", "proxy_token", "session_id"]
    EFFECTIVE_MODE_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    LLM_TOKEN_FIELD_NUMBER: _ClassVar[int]
    PROXY_TOKEN_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    effective_mode: GatewayMode
    expire_time: _timestamp_pb2.Timestamp
    llm_token: str
    proxy_token: str
    session_id: str
    def __init__(self, session_id: _Optional[str] = ..., llm_token: _Optional[str] = ..., proxy_token: _Optional[str] = ..., effective_mode: _Optional[_Union[GatewayMode, str]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class CredentialBroker(_message.Message):
    __slots__ = ["aws_assume_role", "oidc_federation", "platform_identity", "static_secret"]
    AWS_ASSUME_ROLE_FIELD_NUMBER: _ClassVar[int]
    OIDC_FEDERATION_FIELD_NUMBER: _ClassVar[int]
    PLATFORM_IDENTITY_FIELD_NUMBER: _ClassVar[int]
    STATIC_SECRET_FIELD_NUMBER: _ClassVar[int]
    aws_assume_role: AWSAssumeRole
    oidc_federation: OIDCFederation
    platform_identity: PlatformIdentity
    static_secret: str
    def __init__(self, static_secret: _Optional[str] = ..., oidc_federation: _Optional[_Union[OIDCFederation, _Mapping]] = ..., aws_assume_role: _Optional[_Union[AWSAssumeRole, _Mapping]] = ..., platform_identity: _Optional[_Union[PlatformIdentity, _Mapping]] = ...) -> None: ...

class DirectoryFindPeer(_message.Message):
    __slots__ = ["peer_id"]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    peer_id: str
    def __init__(self, peer_id: _Optional[str] = ...) -> None: ...

class DirectoryFindProviders(_message.Message):
    __slots__ = ["key", "limit"]
    KEY_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    key: bytes
    limit: int
    def __init__(self, key: _Optional[bytes] = ..., limit: _Optional[int] = ...) -> None: ...

class DirectoryParameters(_message.Message):
    __slots__ = ["record_ttl", "replication", "reprovide_interval"]
    RECORD_TTL_FIELD_NUMBER: _ClassVar[int]
    REPLICATION_FIELD_NUMBER: _ClassVar[int]
    REPROVIDE_INTERVAL_FIELD_NUMBER: _ClassVar[int]
    record_ttl: _duration_pb2.Duration
    replication: int
    reprovide_interval: _duration_pb2.Duration
    def __init__(self, replication: _Optional[int] = ..., reprovide_interval: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., record_ttl: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ...) -> None: ...

class DirectoryProvide(_message.Message):
    __slots__ = ["addrs", "documents", "ingress", "key", "provider", "service"]
    ADDRS_FIELD_NUMBER: _ClassVar[int]
    DOCUMENTS_FIELD_NUMBER: _ClassVar[int]
    INGRESS_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    SERVICE_FIELD_NUMBER: _ClassVar[int]
    addrs: _containers.RepeatedScalarFieldContainer[str]
    documents: SignedIngressDocuments
    ingress: ServiceIngress
    key: bytes
    provider: str
    service: str
    def __init__(self, key: _Optional[bytes] = ..., addrs: _Optional[_Iterable[str]] = ..., provider: _Optional[str] = ..., service: _Optional[str] = ..., ingress: _Optional[_Union[ServiceIngress, _Mapping]] = ..., documents: _Optional[_Union[SignedIngressDocuments, _Mapping]] = ...) -> None: ...

class DirectoryRequest(_message.Message):
    __slots__ = ["find_peer", "find_providers", "provide", "withdraw"]
    FIND_PEER_FIELD_NUMBER: _ClassVar[int]
    FIND_PROVIDERS_FIELD_NUMBER: _ClassVar[int]
    PROVIDE_FIELD_NUMBER: _ClassVar[int]
    WITHDRAW_FIELD_NUMBER: _ClassVar[int]
    find_peer: DirectoryFindPeer
    find_providers: DirectoryFindProviders
    provide: DirectoryProvide
    withdraw: DirectoryWithdraw
    def __init__(self, provide: _Optional[_Union[DirectoryProvide, _Mapping]] = ..., find_providers: _Optional[_Union[DirectoryFindProviders, _Mapping]] = ..., find_peer: _Optional[_Union[DirectoryFindPeer, _Mapping]] = ..., withdraw: _Optional[_Union[DirectoryWithdraw, _Mapping]] = ...) -> None: ...

class DirectoryResponse(_message.Message):
    __slots__ = ["error", "peer", "providers"]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    PEER_FIELD_NUMBER: _ClassVar[int]
    PROVIDERS_FIELD_NUMBER: _ClassVar[int]
    error: str
    peer: PeerRecord
    providers: _containers.RepeatedCompositeFieldContainer[PeerRecord]
    def __init__(self, providers: _Optional[_Iterable[_Union[PeerRecord, _Mapping]]] = ..., peer: _Optional[_Union[PeerRecord, _Mapping]] = ..., error: _Optional[str] = ...) -> None: ...

class DirectoryWithdraw(_message.Message):
    __slots__ = ["key", "provider"]
    KEY_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    key: bytes
    provider: str
    def __init__(self, key: _Optional[bytes] = ..., provider: _Optional[str] = ...) -> None: ...

class DiscoveredProvider(_message.Message):
    __slots__ = ["local_proxy_url", "peer_id", "srv_description", "srv_name"]
    LOCAL_PROXY_URL_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SRV_DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    SRV_NAME_FIELD_NUMBER: _ClassVar[int]
    local_proxy_url: str
    peer_id: str
    srv_description: str
    srv_name: str
    def __init__(self, peer_id: _Optional[str] = ..., local_proxy_url: _Optional[str] = ..., srv_name: _Optional[str] = ..., srv_description: _Optional[str] = ...) -> None: ...

class EgressAssignmentsRequest(_message.Message):
    __slots__ = []
    def __init__(self) -> None: ...

class EgressAssignmentsResponse(_message.Message):
    __slots__ = ["egress"]
    EGRESS_FIELD_NUMBER: _ClassVar[int]
    egress: _containers.RepeatedCompositeFieldContainer[EgressDestination]
    def __init__(self, egress: _Optional[_Iterable[_Union[EgressDestination, _Mapping]]] = ...) -> None: ...

class EgressDestination(_message.Message):
    __slots__ = ["broker", "credential", "forward_context", "ingress_documents", "inspection", "mode", "name", "ports", "preserve_host", "served_by", "signing", "target_url", "transforms"]
    BROKER_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    FORWARD_CONTEXT_FIELD_NUMBER: _ClassVar[int]
    INGRESS_DOCUMENTS_FIELD_NUMBER: _ClassVar[int]
    INSPECTION_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    PORTS_FIELD_NUMBER: _ClassVar[int]
    PRESERVE_HOST_FIELD_NUMBER: _ClassVar[int]
    SERVED_BY_FIELD_NUMBER: _ClassVar[int]
    SIGNING_FIELD_NUMBER: _ClassVar[int]
    TARGET_URL_FIELD_NUMBER: _ClassVar[int]
    TRANSFORMS_FIELD_NUMBER: _ClassVar[int]
    broker: CredentialBroker
    credential: str
    forward_context: bool
    ingress_documents: _containers.RepeatedCompositeFieldContainer[EgressIngressDocument]
    inspection: Inspection
    mode: EgressMode
    name: str
    ports: _containers.RepeatedScalarFieldContainer[int]
    preserve_host: bool
    served_by: _containers.RepeatedScalarFieldContainer[str]
    signing: HTTPMessageSignature
    target_url: str
    transforms: _containers.RepeatedCompositeFieldContainer[EgressTransform]
    def __init__(self, name: _Optional[str] = ..., target_url: _Optional[str] = ..., credential: _Optional[str] = ..., served_by: _Optional[_Iterable[str]] = ..., broker: _Optional[_Union[CredentialBroker, _Mapping]] = ..., inspection: _Optional[_Union[Inspection, _Mapping]] = ..., mode: _Optional[_Union[EgressMode, str]] = ..., ports: _Optional[_Iterable[int]] = ..., preserve_host: bool = ..., forward_context: bool = ..., signing: _Optional[_Union[HTTPMessageSignature, _Mapping]] = ..., transforms: _Optional[_Iterable[_Union[EgressTransform, _Mapping]]] = ..., ingress_documents: _Optional[_Iterable[_Union[EgressIngressDocument, _Mapping]]] = ...) -> None: ...

class EgressIngressDocument(_message.Message):
    __slots__ = ["body_template", "content_type", "headers", "path"]
    class HeadersEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    BODY_TEMPLATE_FIELD_NUMBER: _ClassVar[int]
    CONTENT_TYPE_FIELD_NUMBER: _ClassVar[int]
    HEADERS_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    body_template: str
    content_type: str
    headers: _containers.ScalarMap[str, str]
    path: str
    def __init__(self, path: _Optional[str] = ..., content_type: _Optional[str] = ..., body_template: _Optional[str] = ..., headers: _Optional[_Mapping[str, str]] = ...) -> None: ...

class EgressJSONMutation(_message.Message):
    __slots__ = ["only_if_absent", "path", "raw_json", "value"]
    ONLY_IF_ABSENT_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    RAW_JSON_FIELD_NUMBER: _ClassVar[int]
    VALUE_FIELD_NUMBER: _ClassVar[int]
    only_if_absent: bool
    path: _containers.RepeatedScalarFieldContainer[str]
    raw_json: bool
    value: str
    def __init__(self, path: _Optional[_Iterable[str]] = ..., value: _Optional[str] = ..., raw_json: bool = ..., only_if_absent: bool = ...) -> None: ...

class EgressTransform(_message.Message):
    __slots__ = ["default_headers", "match", "set_headers", "set_json"]
    class DefaultHeadersEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    class SetHeadersEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    DEFAULT_HEADERS_FIELD_NUMBER: _ClassVar[int]
    MATCH_FIELD_NUMBER: _ClassVar[int]
    SET_HEADERS_FIELD_NUMBER: _ClassVar[int]
    SET_JSON_FIELD_NUMBER: _ClassVar[int]
    default_headers: _containers.ScalarMap[str, str]
    match: EgressTransformMatch
    set_headers: _containers.ScalarMap[str, str]
    set_json: _containers.RepeatedCompositeFieldContainer[EgressJSONMutation]
    def __init__(self, match: _Optional[_Union[EgressTransformMatch, _Mapping]] = ..., set_headers: _Optional[_Mapping[str, str]] = ..., default_headers: _Optional[_Mapping[str, str]] = ..., set_json: _Optional[_Iterable[_Union[EgressJSONMutation, _Mapping]]] = ...) -> None: ...

class EgressTransformMatch(_message.Message):
    __slots__ = ["json_equals", "methods", "path_prefix"]
    class JsonEqualsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    JSON_EQUALS_FIELD_NUMBER: _ClassVar[int]
    METHODS_FIELD_NUMBER: _ClassVar[int]
    PATH_PREFIX_FIELD_NUMBER: _ClassVar[int]
    json_equals: _containers.ScalarMap[str, str]
    methods: _containers.RepeatedScalarFieldContainer[str]
    path_prefix: str
    def __init__(self, methods: _Optional[_Iterable[str]] = ..., path_prefix: _Optional[str] = ..., json_equals: _Optional[_Mapping[str, str]] = ...) -> None: ...

class EnrollRequest(_message.Message):
    __slots__ = ["challenge_signature", "challenge_unix_ms", "jwt", "labels", "peer_id", "public_key", "requested_role"]
    class LabelsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    JWT_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    REQUESTED_ROLE_FIELD_NUMBER: _ClassVar[int]
    challenge_signature: bytes
    challenge_unix_ms: int
    jwt: str
    labels: _containers.ScalarMap[str, str]
    peer_id: str
    public_key: bytes
    requested_role: str
    def __init__(self, jwt: _Optional[str] = ..., peer_id: _Optional[str] = ..., public_key: _Optional[bytes] = ..., requested_role: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., challenge_unix_ms: _Optional[int] = ..., challenge_signature: _Optional[bytes] = ...) -> None: ...

class EnrollResponse(_message.Message):
    __slots__ = ["biscuit_token", "control_plane_public_key", "error_message", "expire_time", "router_addresses"]
    BISCUIT_TOKEN_FIELD_NUMBER: _ClassVar[int]
    CONTROL_PLANE_PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    ROUTER_ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    biscuit_token: bytes
    control_plane_public_key: bytes
    error_message: str
    expire_time: _timestamp_pb2.Timestamp
    router_addresses: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, biscuit_token: _Optional[bytes] = ..., error_message: _Optional[str] = ..., control_plane_public_key: _Optional[bytes] = ..., router_addresses: _Optional[_Iterable[str]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class EnrolledNode(_message.Message):
    __slots__ = ["autonomous_recovery", "banned", "claims_json", "enroll_time", "enrollment_type", "ephemeral", "expire_time", "labels", "owner_id", "peer_id", "role"]
    class LabelsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    AUTONOMOUS_RECOVERY_FIELD_NUMBER: _ClassVar[int]
    BANNED_FIELD_NUMBER: _ClassVar[int]
    CLAIMS_JSON_FIELD_NUMBER: _ClassVar[int]
    ENROLLMENT_TYPE_FIELD_NUMBER: _ClassVar[int]
    ENROLL_TIME_FIELD_NUMBER: _ClassVar[int]
    EPHEMERAL_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    OWNER_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    autonomous_recovery: bool
    banned: bool
    claims_json: str
    enroll_time: _timestamp_pb2.Timestamp
    enrollment_type: str
    ephemeral: bool
    expire_time: _timestamp_pb2.Timestamp
    labels: _containers.ScalarMap[str, str]
    owner_id: str
    peer_id: str
    role: str
    def __init__(self, peer_id: _Optional[str] = ..., role: _Optional[str] = ..., enrollment_type: _Optional[str] = ..., claims_json: _Optional[str] = ..., owner_id: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., enroll_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., banned: bool = ..., autonomous_recovery: bool = ..., ephemeral: bool = ...) -> None: ...

class EnrollmentRequest(_message.Message):
    __slots__ = ["create_time", "id", "labels", "peer_id", "resolve_time", "resolved_by", "status", "token_id"]
    class LabelsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    CREATE_TIME_FIELD_NUMBER: _ClassVar[int]
    ID_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    RESOLVED_BY_FIELD_NUMBER: _ClassVar[int]
    RESOLVE_TIME_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    TOKEN_ID_FIELD_NUMBER: _ClassVar[int]
    create_time: _timestamp_pb2.Timestamp
    id: str
    labels: _containers.ScalarMap[str, str]
    peer_id: str
    resolve_time: _timestamp_pb2.Timestamp
    resolved_by: str
    status: EnrollmentStatus
    token_id: str
    def __init__(self, id: _Optional[str] = ..., peer_id: _Optional[str] = ..., token_id: _Optional[str] = ..., status: _Optional[_Union[EnrollmentStatus, str]] = ..., labels: _Optional[_Mapping[str, str]] = ..., create_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., resolve_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., resolved_by: _Optional[str] = ...) -> None: ...

class EnrollmentRequestListResponse(_message.Message):
    __slots__ = ["requests"]
    REQUESTS_FIELD_NUMBER: _ClassVar[int]
    requests: _containers.RepeatedCompositeFieldContainer[EnrollmentRequest]
    def __init__(self, requests: _Optional[_Iterable[_Union[EnrollmentRequest, _Mapping]]] = ...) -> None: ...

class ExtProc(_message.Message):
    __slots__ = ["allow_mode_override", "ca", "client_certificate", "failure_mode_allow", "max_buffered_bytes", "message_timeout", "processing_mode", "target"]
    ALLOW_MODE_OVERRIDE_FIELD_NUMBER: _ClassVar[int]
    CA_FIELD_NUMBER: _ClassVar[int]
    CLIENT_CERTIFICATE_FIELD_NUMBER: _ClassVar[int]
    FAILURE_MODE_ALLOW_FIELD_NUMBER: _ClassVar[int]
    MAX_BUFFERED_BYTES_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_TIMEOUT_FIELD_NUMBER: _ClassVar[int]
    PROCESSING_MODE_FIELD_NUMBER: _ClassVar[int]
    TARGET_FIELD_NUMBER: _ClassVar[int]
    allow_mode_override: bool
    ca: str
    client_certificate: str
    failure_mode_allow: bool
    max_buffered_bytes: int
    message_timeout: _duration_pb2.Duration
    processing_mode: ExtProcProcessingMode
    target: str
    def __init__(self, target: _Optional[str] = ..., ca: _Optional[str] = ..., client_certificate: _Optional[str] = ..., processing_mode: _Optional[_Union[ExtProcProcessingMode, _Mapping]] = ..., allow_mode_override: bool = ..., message_timeout: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., failure_mode_allow: bool = ..., max_buffered_bytes: _Optional[int] = ...) -> None: ...

class ExtProcProcessingMode(_message.Message):
    __slots__ = ["request_body_mode", "request_header_mode", "request_trailer_mode", "response_body_mode", "response_header_mode", "response_trailer_mode"]
    class BodyMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
        __slots__ = []
    class HeaderMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
        __slots__ = []
    BUFFERED: ExtProcProcessingMode.BodyMode
    BUFFERED_PARTIAL: ExtProcProcessingMode.BodyMode
    FULL_DUPLEX_STREAMED: ExtProcProcessingMode.BodyMode
    HEADER_MODE_DEFAULT: ExtProcProcessingMode.HeaderMode
    NONE: ExtProcProcessingMode.BodyMode
    REQUEST_BODY_MODE_FIELD_NUMBER: _ClassVar[int]
    REQUEST_HEADER_MODE_FIELD_NUMBER: _ClassVar[int]
    REQUEST_TRAILER_MODE_FIELD_NUMBER: _ClassVar[int]
    RESPONSE_BODY_MODE_FIELD_NUMBER: _ClassVar[int]
    RESPONSE_HEADER_MODE_FIELD_NUMBER: _ClassVar[int]
    RESPONSE_TRAILER_MODE_FIELD_NUMBER: _ClassVar[int]
    SEND: ExtProcProcessingMode.HeaderMode
    SKIP: ExtProcProcessingMode.HeaderMode
    STREAMED: ExtProcProcessingMode.BodyMode
    request_body_mode: ExtProcProcessingMode.BodyMode
    request_header_mode: ExtProcProcessingMode.HeaderMode
    request_trailer_mode: ExtProcProcessingMode.HeaderMode
    response_body_mode: ExtProcProcessingMode.BodyMode
    response_header_mode: ExtProcProcessingMode.HeaderMode
    response_trailer_mode: ExtProcProcessingMode.HeaderMode
    def __init__(self, request_header_mode: _Optional[_Union[ExtProcProcessingMode.HeaderMode, str]] = ..., response_header_mode: _Optional[_Union[ExtProcProcessingMode.HeaderMode, str]] = ..., request_body_mode: _Optional[_Union[ExtProcProcessingMode.BodyMode, str]] = ..., response_body_mode: _Optional[_Union[ExtProcProcessingMode.BodyMode, str]] = ..., request_trailer_mode: _Optional[_Union[ExtProcProcessingMode.HeaderMode, str]] = ..., response_trailer_mode: _Optional[_Union[ExtProcProcessingMode.HeaderMode, str]] = ...) -> None: ...

class GatewayMeshAttachRequest(_message.Message):
    __slots__ = ["bootstrap_token", "control_plane_url", "initial_mode", "jwt", "oidc_session"]
    BOOTSTRAP_TOKEN_FIELD_NUMBER: _ClassVar[int]
    CONTROL_PLANE_URL_FIELD_NUMBER: _ClassVar[int]
    INITIAL_MODE_FIELD_NUMBER: _ClassVar[int]
    JWT_FIELD_NUMBER: _ClassVar[int]
    OIDC_SESSION_FIELD_NUMBER: _ClassVar[int]
    bootstrap_token: str
    control_plane_url: str
    initial_mode: GatewayMode
    jwt: str
    oidc_session: OIDCSession
    def __init__(self, control_plane_url: _Optional[str] = ..., jwt: _Optional[str] = ..., bootstrap_token: _Optional[str] = ..., initial_mode: _Optional[_Union[GatewayMode, str]] = ..., oidc_session: _Optional[_Union[OIDCSession, _Mapping]] = ...) -> None: ...

class GatewayPolicy(_message.Message):
    __slots__ = ["forbid_mesh_detach", "forbid_static_local_api_keys", "locked_mode", "mandatory_egress_floor", "max_session_ttl", "require_inspected_inference"]
    class MandatoryEgressFloorEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    FORBID_MESH_DETACH_FIELD_NUMBER: _ClassVar[int]
    FORBID_STATIC_LOCAL_API_KEYS_FIELD_NUMBER: _ClassVar[int]
    LOCKED_MODE_FIELD_NUMBER: _ClassVar[int]
    MANDATORY_EGRESS_FLOOR_FIELD_NUMBER: _ClassVar[int]
    MAX_SESSION_TTL_FIELD_NUMBER: _ClassVar[int]
    REQUIRE_INSPECTED_INFERENCE_FIELD_NUMBER: _ClassVar[int]
    forbid_mesh_detach: bool
    forbid_static_local_api_keys: bool
    locked_mode: GatewayMode
    mandatory_egress_floor: _containers.ScalarMap[str, str]
    max_session_ttl: _duration_pb2.Duration
    require_inspected_inference: bool
    def __init__(self, locked_mode: _Optional[_Union[GatewayMode, str]] = ..., mandatory_egress_floor: _Optional[_Mapping[str, str]] = ..., forbid_mesh_detach: bool = ..., forbid_static_local_api_keys: bool = ..., require_inspected_inference: bool = ..., max_session_ttl: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ...) -> None: ...

class GatewayProviderStatus(_message.Message):
    __slots__ = ["backend", "healthy", "labels", "models", "name", "protocol", "trust_zone"]
    class LabelsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    BACKEND_FIELD_NUMBER: _ClassVar[int]
    HEALTHY_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    MODELS_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_FIELD_NUMBER: _ClassVar[int]
    TRUST_ZONE_FIELD_NUMBER: _ClassVar[int]
    backend: str
    healthy: bool
    labels: _containers.ScalarMap[str, str]
    models: _containers.RepeatedScalarFieldContainer[str]
    name: str
    protocol: str
    trust_zone: str
    def __init__(self, name: _Optional[str] = ..., protocol: _Optional[str] = ..., backend: _Optional[str] = ..., trust_zone: _Optional[str] = ..., healthy: bool = ..., models: _Optional[_Iterable[str]] = ..., labels: _Optional[_Mapping[str, str]] = ...) -> None: ...

class GatewayRecentEvent(_message.Message):
    __slots__ = ["cache_read_tokens", "client", "decision", "duration_ms", "error_code", "estimated_cost_usd", "estimated_saved_usd", "event_time", "http_status", "ingress_protocol", "input_tokens", "output_tokens", "provider", "request_id", "requested_model", "served_model", "session_id", "translated", "trust_zone", "ttft_ms", "upstream_protocol"]
    CACHE_READ_TOKENS_FIELD_NUMBER: _ClassVar[int]
    CLIENT_FIELD_NUMBER: _ClassVar[int]
    DECISION_FIELD_NUMBER: _ClassVar[int]
    DURATION_MS_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ESTIMATED_COST_USD_FIELD_NUMBER: _ClassVar[int]
    ESTIMATED_SAVED_USD_FIELD_NUMBER: _ClassVar[int]
    EVENT_TIME_FIELD_NUMBER: _ClassVar[int]
    HTTP_STATUS_FIELD_NUMBER: _ClassVar[int]
    INGRESS_PROTOCOL_FIELD_NUMBER: _ClassVar[int]
    INPUT_TOKENS_FIELD_NUMBER: _ClassVar[int]
    OUTPUT_TOKENS_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    REQUESTED_MODEL_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SERVED_MODEL_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    TRANSLATED_FIELD_NUMBER: _ClassVar[int]
    TRUST_ZONE_FIELD_NUMBER: _ClassVar[int]
    TTFT_MS_FIELD_NUMBER: _ClassVar[int]
    UPSTREAM_PROTOCOL_FIELD_NUMBER: _ClassVar[int]
    cache_read_tokens: int
    client: str
    decision: str
    duration_ms: int
    error_code: str
    estimated_cost_usd: float
    estimated_saved_usd: float
    event_time: _timestamp_pb2.Timestamp
    http_status: int
    ingress_protocol: str
    input_tokens: int
    output_tokens: int
    provider: str
    request_id: str
    requested_model: str
    served_model: str
    session_id: str
    translated: bool
    trust_zone: str
    ttft_ms: int
    upstream_protocol: str
    def __init__(self, event_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., request_id: _Optional[str] = ..., session_id: _Optional[str] = ..., client: _Optional[str] = ..., trust_zone: _Optional[str] = ..., provider: _Optional[str] = ..., requested_model: _Optional[str] = ..., served_model: _Optional[str] = ..., ingress_protocol: _Optional[str] = ..., upstream_protocol: _Optional[str] = ..., translated: bool = ..., input_tokens: _Optional[int] = ..., output_tokens: _Optional[int] = ..., cache_read_tokens: _Optional[int] = ..., estimated_cost_usd: _Optional[float] = ..., estimated_saved_usd: _Optional[float] = ..., ttft_ms: _Optional[int] = ..., duration_ms: _Optional[int] = ..., http_status: _Optional[int] = ..., decision: _Optional[str] = ..., error_code: _Optional[str] = ...) -> None: ...

class GatewayRecentEventsResponse(_message.Message):
    __slots__ = ["events"]
    EVENTS_FIELD_NUMBER: _ClassVar[int]
    events: _containers.RepeatedCompositeFieldContainer[GatewayRecentEvent]
    def __init__(self, events: _Optional[_Iterable[_Union[GatewayRecentEvent, _Mapping]]] = ...) -> None: ...

class GatewayStatsResponse(_message.Message):
    __slots__ = ["buckets", "by_trust_zone", "end_time", "group_by", "start_time", "totals"]
    class ByTrustZoneEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: GatewayUsageBucket
        def __init__(self, key: _Optional[str] = ..., value: _Optional[_Union[GatewayUsageBucket, _Mapping]] = ...) -> None: ...
    BUCKETS_FIELD_NUMBER: _ClassVar[int]
    BY_TRUST_ZONE_FIELD_NUMBER: _ClassVar[int]
    END_TIME_FIELD_NUMBER: _ClassVar[int]
    GROUP_BY_FIELD_NUMBER: _ClassVar[int]
    START_TIME_FIELD_NUMBER: _ClassVar[int]
    TOTALS_FIELD_NUMBER: _ClassVar[int]
    buckets: _containers.RepeatedCompositeFieldContainer[GatewayUsageBucket]
    by_trust_zone: _containers.MessageMap[str, GatewayUsageBucket]
    end_time: _timestamp_pb2.Timestamp
    group_by: str
    start_time: _timestamp_pb2.Timestamp
    totals: GatewayUsageBucket
    def __init__(self, start_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., end_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., totals: _Optional[_Union[GatewayUsageBucket, _Mapping]] = ..., group_by: _Optional[str] = ..., buckets: _Optional[_Iterable[_Union[GatewayUsageBucket, _Mapping]]] = ..., by_trust_zone: _Optional[_Mapping[str, GatewayUsageBucket]] = ...) -> None: ...

class GatewayStatusResponse(_message.Message):
    __slots__ = ["active_model", "active_provider", "control_plane_url", "effective_policy", "last_remapped", "last_served_backend", "last_served_model", "last_translated", "mesh_attached", "mesh_connected", "mesh_model_count", "mode", "org_locked", "peer_id", "preference", "providers", "sessions", "ui_url"]
    ACTIVE_MODEL_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_PROVIDER_FIELD_NUMBER: _ClassVar[int]
    CONTROL_PLANE_URL_FIELD_NUMBER: _ClassVar[int]
    EFFECTIVE_POLICY_FIELD_NUMBER: _ClassVar[int]
    LAST_REMAPPED_FIELD_NUMBER: _ClassVar[int]
    LAST_SERVED_BACKEND_FIELD_NUMBER: _ClassVar[int]
    LAST_SERVED_MODEL_FIELD_NUMBER: _ClassVar[int]
    LAST_TRANSLATED_FIELD_NUMBER: _ClassVar[int]
    MESH_ATTACHED_FIELD_NUMBER: _ClassVar[int]
    MESH_CONNECTED_FIELD_NUMBER: _ClassVar[int]
    MESH_MODEL_COUNT_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    ORG_LOCKED_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    PREFERENCE_FIELD_NUMBER: _ClassVar[int]
    PROVIDERS_FIELD_NUMBER: _ClassVar[int]
    SESSIONS_FIELD_NUMBER: _ClassVar[int]
    UI_URL_FIELD_NUMBER: _ClassVar[int]
    active_model: str
    active_provider: str
    control_plane_url: str
    effective_policy: GatewayPolicy
    last_remapped: bool
    last_served_backend: str
    last_served_model: str
    last_translated: bool
    mesh_attached: bool
    mesh_connected: bool
    mesh_model_count: int
    mode: GatewayMode
    org_locked: bool
    peer_id: str
    preference: RoutePreference
    providers: _containers.RepeatedCompositeFieldContainer[GatewayProviderStatus]
    sessions: _containers.RepeatedCompositeFieldContainer[GatewayWrapSessionInfo]
    ui_url: str
    def __init__(self, mode: _Optional[_Union[GatewayMode, str]] = ..., preference: _Optional[_Union[RoutePreference, str]] = ..., org_locked: bool = ..., effective_policy: _Optional[_Union[GatewayPolicy, _Mapping]] = ..., mesh_attached: bool = ..., mesh_connected: bool = ..., peer_id: _Optional[str] = ..., control_plane_url: _Optional[str] = ..., active_provider: _Optional[str] = ..., active_model: _Optional[str] = ..., last_served_backend: _Optional[str] = ..., last_served_model: _Optional[str] = ..., last_remapped: bool = ..., last_translated: bool = ..., providers: _Optional[_Iterable[_Union[GatewayProviderStatus, _Mapping]]] = ..., mesh_model_count: _Optional[int] = ..., sessions: _Optional[_Iterable[_Union[GatewayWrapSessionInfo, _Mapping]]] = ..., ui_url: _Optional[str] = ...) -> None: ...

class GatewayUISessionResponse(_message.Message):
    __slots__ = ["expire_time", "token", "url"]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    URL_FIELD_NUMBER: _ClassVar[int]
    expire_time: _timestamp_pb2.Timestamp
    token: str
    url: str
    def __init__(self, token: _Optional[str] = ..., url: _Optional[str] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GatewayUsageBucket(_message.Message):
    __slots__ = ["avg_duration_ms", "avg_ttft_ms", "blocked", "cache_creation_tokens", "cache_read_tokens", "errors", "estimated_cost_usd", "estimated_saved_usd", "failovers", "input_tokens", "key", "output_tokens", "reasoning_tokens", "requests", "translations", "trust_zone"]
    AVG_DURATION_MS_FIELD_NUMBER: _ClassVar[int]
    AVG_TTFT_MS_FIELD_NUMBER: _ClassVar[int]
    BLOCKED_FIELD_NUMBER: _ClassVar[int]
    CACHE_CREATION_TOKENS_FIELD_NUMBER: _ClassVar[int]
    CACHE_READ_TOKENS_FIELD_NUMBER: _ClassVar[int]
    ERRORS_FIELD_NUMBER: _ClassVar[int]
    ESTIMATED_COST_USD_FIELD_NUMBER: _ClassVar[int]
    ESTIMATED_SAVED_USD_FIELD_NUMBER: _ClassVar[int]
    FAILOVERS_FIELD_NUMBER: _ClassVar[int]
    INPUT_TOKENS_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    OUTPUT_TOKENS_FIELD_NUMBER: _ClassVar[int]
    REASONING_TOKENS_FIELD_NUMBER: _ClassVar[int]
    REQUESTS_FIELD_NUMBER: _ClassVar[int]
    TRANSLATIONS_FIELD_NUMBER: _ClassVar[int]
    TRUST_ZONE_FIELD_NUMBER: _ClassVar[int]
    avg_duration_ms: float
    avg_ttft_ms: float
    blocked: int
    cache_creation_tokens: int
    cache_read_tokens: int
    errors: int
    estimated_cost_usd: float
    estimated_saved_usd: float
    failovers: int
    input_tokens: int
    key: str
    output_tokens: int
    reasoning_tokens: int
    requests: int
    translations: int
    trust_zone: str
    def __init__(self, key: _Optional[str] = ..., trust_zone: _Optional[str] = ..., requests: _Optional[int] = ..., errors: _Optional[int] = ..., blocked: _Optional[int] = ..., failovers: _Optional[int] = ..., translations: _Optional[int] = ..., input_tokens: _Optional[int] = ..., output_tokens: _Optional[int] = ..., cache_read_tokens: _Optional[int] = ..., cache_creation_tokens: _Optional[int] = ..., reasoning_tokens: _Optional[int] = ..., estimated_cost_usd: _Optional[float] = ..., estimated_saved_usd: _Optional[float] = ..., avg_ttft_ms: _Optional[float] = ..., avg_duration_ms: _Optional[float] = ...) -> None: ...

class GatewayVisibleModelsResponse(_message.Message):
    __slots__ = ["mode", "models"]
    MODELS_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    mode: GatewayMode
    models: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, mode: _Optional[_Union[GatewayMode, str]] = ..., models: _Optional[_Iterable[str]] = ...) -> None: ...

class GatewayWrapSessionInfo(_message.Message):
    __slots__ = ["client", "create_time", "cwd", "expire_time", "mode", "pinned_model", "pinned_provider", "session_id"]
    CLIENT_FIELD_NUMBER: _ClassVar[int]
    CREATE_TIME_FIELD_NUMBER: _ClassVar[int]
    CWD_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    PINNED_MODEL_FIELD_NUMBER: _ClassVar[int]
    PINNED_PROVIDER_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    client: str
    create_time: _timestamp_pb2.Timestamp
    cwd: str
    expire_time: _timestamp_pb2.Timestamp
    mode: GatewayMode
    pinned_model: str
    pinned_provider: str
    session_id: str
    def __init__(self, session_id: _Optional[str] = ..., client: _Optional[str] = ..., cwd: _Optional[str] = ..., mode: _Optional[_Union[GatewayMode, str]] = ..., pinned_provider: _Optional[str] = ..., pinned_model: _Optional[str] = ..., create_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class HTTPGrant(_message.Message):
    __slots__ = ["methods", "paths", "service"]
    METHODS_FIELD_NUMBER: _ClassVar[int]
    PATHS_FIELD_NUMBER: _ClassVar[int]
    SERVICE_FIELD_NUMBER: _ClassVar[int]
    methods: _containers.RepeatedScalarFieldContainer[str]
    paths: _containers.RepeatedScalarFieldContainer[str]
    service: str
    def __init__(self, service: _Optional[str] = ..., methods: _Optional[_Iterable[str]] = ..., paths: _Optional[_Iterable[str]] = ...) -> None: ...

class HTTPMessageSignature(_message.Message):
    __slots__ = ["disable_content_digest", "extra_headers", "key", "key_directory_url", "label", "max_body_bytes", "publish_public_key", "tag"]
    DISABLE_CONTENT_DIGEST_FIELD_NUMBER: _ClassVar[int]
    EXTRA_HEADERS_FIELD_NUMBER: _ClassVar[int]
    KEY_DIRECTORY_URL_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    LABEL_FIELD_NUMBER: _ClassVar[int]
    MAX_BODY_BYTES_FIELD_NUMBER: _ClassVar[int]
    PUBLISH_PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    disable_content_digest: bool
    extra_headers: _containers.RepeatedScalarFieldContainer[str]
    key: str
    key_directory_url: str
    label: str
    max_body_bytes: int
    publish_public_key: bool
    tag: str
    def __init__(self, key: _Optional[str] = ..., label: _Optional[str] = ..., disable_content_digest: bool = ..., extra_headers: _Optional[_Iterable[str]] = ..., tag: _Optional[str] = ..., publish_public_key: bool = ..., key_directory_url: _Optional[str] = ..., max_body_bytes: _Optional[int] = ...) -> None: ...

class IdentityEvidenceResponse(_message.Message):
    __slots__ = ["biscuit", "biscuit_expire_time", "check_time", "control_plane_url", "peer_id", "trusted_control_plane_keys"]
    BISCUIT_EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    CHECK_TIME_FIELD_NUMBER: _ClassVar[int]
    CONTROL_PLANE_URL_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    TRUSTED_CONTROL_PLANE_KEYS_FIELD_NUMBER: _ClassVar[int]
    biscuit: bytes
    biscuit_expire_time: _timestamp_pb2.Timestamp
    check_time: _timestamp_pb2.Timestamp
    control_plane_url: str
    peer_id: str
    trusted_control_plane_keys: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, peer_id: _Optional[str] = ..., biscuit: _Optional[bytes] = ..., biscuit_expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., control_plane_url: _Optional[str] = ..., trusted_control_plane_keys: _Optional[_Iterable[bytes]] = ..., check_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class IngressDocument(_message.Message):
    __slots__ = ["body", "content_type", "headers", "path", "signature_authority"]
    class HeadersEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    BODY_FIELD_NUMBER: _ClassVar[int]
    CONTENT_TYPE_FIELD_NUMBER: _ClassVar[int]
    HEADERS_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_AUTHORITY_FIELD_NUMBER: _ClassVar[int]
    body: bytes
    content_type: str
    headers: _containers.ScalarMap[str, str]
    path: str
    signature_authority: str
    def __init__(self, path: _Optional[str] = ..., content_type: _Optional[str] = ..., body: _Optional[bytes] = ..., headers: _Optional[_Mapping[str, str]] = ..., signature_authority: _Optional[str] = ...) -> None: ...

class IngressDocumentBundle(_message.Message):
    __slots__ = ["documents", "expire_time", "peer_id", "sign_time"]
    DOCUMENTS_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SIGN_TIME_FIELD_NUMBER: _ClassVar[int]
    documents: _containers.RepeatedCompositeFieldContainer[IngressDocument]
    expire_time: _timestamp_pb2.Timestamp
    peer_id: str
    sign_time: _timestamp_pb2.Timestamp
    def __init__(self, peer_id: _Optional[str] = ..., documents: _Optional[_Iterable[_Union[IngressDocument, _Mapping]]] = ..., sign_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class IngressGrant(_message.Message):
    __slots__ = ["allowed_auth_modes", "services"]
    ALLOWED_AUTH_MODES_FIELD_NUMBER: _ClassVar[int]
    SERVICES_FIELD_NUMBER: _ClassVar[int]
    allowed_auth_modes: _containers.RepeatedScalarFieldContainer[IngressAuthMode]
    services: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, services: _Optional[_Iterable[str]] = ..., allowed_auth_modes: _Optional[_Iterable[_Union[IngressAuthMode, str]]] = ...) -> None: ...

class Inspection(_message.Message):
    __slots__ = ["inspectors"]
    INSPECTORS_FIELD_NUMBER: _ClassVar[int]
    inspectors: _containers.RepeatedCompositeFieldContainer[Inspector]
    def __init__(self, inspectors: _Optional[_Iterable[_Union[Inspector, _Mapping]]] = ...) -> None: ...

class Inspector(_message.Message):
    __slots__ = ["ext_proc", "model_armor"]
    EXT_PROC_FIELD_NUMBER: _ClassVar[int]
    MODEL_ARMOR_FIELD_NUMBER: _ClassVar[int]
    ext_proc: ExtProc
    model_armor: ModelArmor
    def __init__(self, model_armor: _Optional[_Union[ModelArmor, _Mapping]] = ..., ext_proc: _Optional[_Union[ExtProc, _Mapping]] = ...) -> None: ...

class KeysResponse(_message.Message):
    __slots__ = ["public_keys", "sign_time", "signatures"]
    PUBLIC_KEYS_FIELD_NUMBER: _ClassVar[int]
    SIGNATURES_FIELD_NUMBER: _ClassVar[int]
    SIGN_TIME_FIELD_NUMBER: _ClassVar[int]
    public_keys: _containers.RepeatedScalarFieldContainer[bytes]
    sign_time: _timestamp_pb2.Timestamp
    signatures: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, public_keys: _Optional[_Iterable[bytes]] = ..., sign_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., signatures: _Optional[_Iterable[bytes]] = ...) -> None: ...

class MemberCredential(_message.Message):
    __slots__ = ["biscuit", "control_plane_url", "expire_time", "issued_under_keys", "oidc_session", "router_addresses", "trusted_keys"]
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    CONTROL_PLANE_URL_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    ISSUED_UNDER_KEYS_FIELD_NUMBER: _ClassVar[int]
    OIDC_SESSION_FIELD_NUMBER: _ClassVar[int]
    ROUTER_ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    TRUSTED_KEYS_FIELD_NUMBER: _ClassVar[int]
    biscuit: bytes
    control_plane_url: str
    expire_time: _timestamp_pb2.Timestamp
    issued_under_keys: _containers.RepeatedScalarFieldContainer[bytes]
    oidc_session: OIDCSession
    router_addresses: _containers.RepeatedScalarFieldContainer[str]
    trusted_keys: _containers.RepeatedCompositeFieldContainer[TrustedSigningKey]
    def __init__(self, control_plane_url: _Optional[str] = ..., biscuit: _Optional[bytes] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., trusted_keys: _Optional[_Iterable[_Union[TrustedSigningKey, _Mapping]]] = ..., issued_under_keys: _Optional[_Iterable[bytes]] = ..., router_addresses: _Optional[_Iterable[str]] = ..., oidc_session: _Optional[_Union[OIDCSession, _Mapping]] = ...) -> None: ...

class MeshEvent(_message.Message):
    __slots__ = ["event_time", "new_public_key", "peer_id", "signature", "type"]
    class Type(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
        __slots__ = []
    BANNED: MeshEvent.Type
    EVENT_TIME_FIELD_NUMBER: _ClassVar[int]
    KEY_ROTATION: MeshEvent.Type
    NEW_PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    POLICY_UPDATE: MeshEvent.Type
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    TYPE_FIELD_NUMBER: _ClassVar[int]
    event_time: _timestamp_pb2.Timestamp
    new_public_key: bytes
    peer_id: str
    signature: bytes
    type: MeshEvent.Type
    def __init__(self, type: _Optional[_Union[MeshEvent.Type, str]] = ..., peer_id: _Optional[str] = ..., event_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., new_public_key: _Optional[bytes] = ..., signature: _Optional[bytes] = ...) -> None: ...

class ModelArmor(_message.Message):
    __slots__ = ["fail_open", "response", "template", "timeout"]
    FAIL_OPEN_FIELD_NUMBER: _ClassVar[int]
    RESPONSE_FIELD_NUMBER: _ClassVar[int]
    TEMPLATE_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_FIELD_NUMBER: _ClassVar[int]
    fail_open: bool
    response: ResponseInspection
    template: str
    timeout: _duration_pb2.Duration
    def __init__(self, template: _Optional[str] = ..., response: _Optional[_Union[ResponseInspection, str]] = ..., fail_open: bool = ..., timeout: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ...) -> None: ...

class NodeCatalogReport(_message.Message):
    __slots__ = ["services"]
    SERVICES_FIELD_NUMBER: _ClassVar[int]
    services: _containers.RepeatedCompositeFieldContainer[ServiceInfo]
    def __init__(self, services: _Optional[_Iterable[_Union[ServiceInfo, _Mapping]]] = ...) -> None: ...

class NodeListResponse(_message.Message):
    __slots__ = ["next_page_token", "nodes"]
    NEXT_PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    NODES_FIELD_NUMBER: _ClassVar[int]
    next_page_token: str
    nodes: _containers.RepeatedCompositeFieldContainer[EnrolledNode]
    def __init__(self, nodes: _Optional[_Iterable[_Union[EnrolledNode, _Mapping]]] = ..., next_page_token: _Optional[str] = ...) -> None: ...

class NodeServices(_message.Message):
    __slots__ = ["report_time", "services"]
    REPORT_TIME_FIELD_NUMBER: _ClassVar[int]
    SERVICES_FIELD_NUMBER: _ClassVar[int]
    report_time: _timestamp_pb2.Timestamp
    services: _containers.RepeatedCompositeFieldContainer[ServiceInfo]
    def __init__(self, services: _Optional[_Iterable[_Union[ServiceInfo, _Mapping]]] = ..., report_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class OIDCFederation(_message.Message):
    __slots__ = ["audience", "impersonate", "scopes", "token_endpoint"]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    IMPERSONATE_FIELD_NUMBER: _ClassVar[int]
    SCOPES_FIELD_NUMBER: _ClassVar[int]
    TOKEN_ENDPOINT_FIELD_NUMBER: _ClassVar[int]
    audience: str
    impersonate: str
    scopes: _containers.RepeatedScalarFieldContainer[str]
    token_endpoint: str
    def __init__(self, token_endpoint: _Optional[str] = ..., audience: _Optional[str] = ..., impersonate: _Optional[str] = ..., scopes: _Optional[_Iterable[str]] = ...) -> None: ...

class OIDCSession(_message.Message):
    __slots__ = ["audience", "client_id", "issuer", "refresh_token"]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    CLIENT_ID_FIELD_NUMBER: _ClassVar[int]
    ISSUER_FIELD_NUMBER: _ClassVar[int]
    REFRESH_TOKEN_FIELD_NUMBER: _ClassVar[int]
    audience: str
    client_id: str
    issuer: str
    refresh_token: str
    def __init__(self, issuer: _Optional[str] = ..., client_id: _Optional[str] = ..., audience: _Optional[str] = ..., refresh_token: _Optional[str] = ...) -> None: ...

class PeerEvidenceResponse(_message.Message):
    __slots__ = ["biscuit", "check_time", "expire_time", "labels", "peer_id", "revocation_ids", "roles", "verifying_key"]
    class LabelsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    CHECK_TIME_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_IDS_FIELD_NUMBER: _ClassVar[int]
    ROLES_FIELD_NUMBER: _ClassVar[int]
    VERIFYING_KEY_FIELD_NUMBER: _ClassVar[int]
    biscuit: bytes
    check_time: _timestamp_pb2.Timestamp
    expire_time: _timestamp_pb2.Timestamp
    labels: _containers.ScalarMap[str, str]
    peer_id: str
    revocation_ids: _containers.RepeatedScalarFieldContainer[str]
    roles: _containers.RepeatedScalarFieldContainer[str]
    verifying_key: bytes
    def __init__(self, peer_id: _Optional[str] = ..., biscuit: _Optional[bytes] = ..., verifying_key: _Optional[bytes] = ..., roles: _Optional[_Iterable[str]] = ..., labels: _Optional[_Mapping[str, str]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., revocation_ids: _Optional[_Iterable[str]] = ..., check_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class PeerRecord(_message.Message):
    __slots__ = ["addrs", "documents", "ingress", "peer_id"]
    ADDRS_FIELD_NUMBER: _ClassVar[int]
    DOCUMENTS_FIELD_NUMBER: _ClassVar[int]
    INGRESS_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    addrs: _containers.RepeatedScalarFieldContainer[str]
    documents: SignedIngressDocuments
    ingress: ServiceIngress
    peer_id: str
    def __init__(self, peer_id: _Optional[str] = ..., addrs: _Optional[_Iterable[str]] = ..., ingress: _Optional[_Union[ServiceIngress, _Mapping]] = ..., documents: _Optional[_Union[SignedIngressDocuments, _Mapping]] = ...) -> None: ...

class PlatformIdentity(_message.Message):
    __slots__ = ["scopes"]
    SCOPES_FIELD_NUMBER: _ClassVar[int]
    scopes: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, scopes: _Optional[_Iterable[str]] = ...) -> None: ...

class PolicyBinding(_message.Message):
    __slots__ = ["claims", "members", "role"]
    class ClaimsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    CLAIMS_FIELD_NUMBER: _ClassVar[int]
    MEMBERS_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    claims: _containers.ScalarMap[str, str]
    members: _containers.RepeatedScalarFieldContainer[str]
    role: str
    def __init__(self, role: _Optional[str] = ..., members: _Optional[_Iterable[str]] = ..., claims: _Optional[_Mapping[str, str]] = ...) -> None: ...

class PolicyConfig(_message.Message):
    __slots__ = ["attested_claims", "bindings", "egress", "gateway_policy", "roles"]
    ATTESTED_CLAIMS_FIELD_NUMBER: _ClassVar[int]
    BINDINGS_FIELD_NUMBER: _ClassVar[int]
    EGRESS_FIELD_NUMBER: _ClassVar[int]
    GATEWAY_POLICY_FIELD_NUMBER: _ClassVar[int]
    ROLES_FIELD_NUMBER: _ClassVar[int]
    attested_claims: _containers.RepeatedScalarFieldContainer[str]
    bindings: _containers.RepeatedCompositeFieldContainer[PolicyBinding]
    egress: _containers.RepeatedCompositeFieldContainer[EgressDestination]
    gateway_policy: GatewayPolicy
    roles: _containers.RepeatedCompositeFieldContainer[PolicyRole]
    def __init__(self, roles: _Optional[_Iterable[_Union[PolicyRole, _Mapping]]] = ..., bindings: _Optional[_Iterable[_Union[PolicyBinding, _Mapping]]] = ..., egress: _Optional[_Iterable[_Union[EgressDestination, _Mapping]]] = ..., attested_claims: _Optional[_Iterable[str]] = ..., gateway_policy: _Optional[_Union[GatewayPolicy, _Mapping]] = ...) -> None: ...

class PolicyConfigGetRequest(_message.Message):
    __slots__ = []
    def __init__(self) -> None: ...

class PolicyConfigGetResponse(_message.Message):
    __slots__ = ["datalog_rules", "gateway_policy"]
    DATALOG_RULES_FIELD_NUMBER: _ClassVar[int]
    GATEWAY_POLICY_FIELD_NUMBER: _ClassVar[int]
    datalog_rules: _containers.RepeatedScalarFieldContainer[str]
    gateway_policy: GatewayPolicy
    def __init__(self, datalog_rules: _Optional[_Iterable[str]] = ..., gateway_policy: _Optional[_Union[GatewayPolicy, _Mapping]] = ...) -> None: ...

class PolicyConfigUpdateResponse(_message.Message):
    __slots__ = ["error", "success"]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    error: str
    success: bool
    def __init__(self, success: bool = ..., error: _Optional[str] = ...) -> None: ...

class PolicyRole(_message.Message):
    __slots__ = ["allow_ingress_documents", "allowed_ingress", "allowed_labels", "allowed_publish", "allowed_services", "allowed_targets", "custom_datalog", "http", "name"]
    ALLOWED_INGRESS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_LABELS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_PUBLISH_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_SERVICES_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_TARGETS_FIELD_NUMBER: _ClassVar[int]
    ALLOW_INGRESS_DOCUMENTS_FIELD_NUMBER: _ClassVar[int]
    CUSTOM_DATALOG_FIELD_NUMBER: _ClassVar[int]
    HTTP_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    allow_ingress_documents: bool
    allowed_ingress: _containers.RepeatedCompositeFieldContainer[IngressGrant]
    allowed_labels: _containers.RepeatedScalarFieldContainer[str]
    allowed_publish: _containers.RepeatedScalarFieldContainer[str]
    allowed_services: _containers.RepeatedScalarFieldContainer[str]
    allowed_targets: _containers.RepeatedScalarFieldContainer[str]
    custom_datalog: _containers.RepeatedScalarFieldContainer[str]
    http: _containers.RepeatedCompositeFieldContainer[HTTPGrant]
    name: str
    def __init__(self, name: _Optional[str] = ..., allowed_targets: _Optional[_Iterable[str]] = ..., allowed_services: _Optional[_Iterable[str]] = ..., custom_datalog: _Optional[_Iterable[str]] = ..., allowed_labels: _Optional[_Iterable[str]] = ..., http: _Optional[_Iterable[_Union[HTTPGrant, _Mapping]]] = ..., allowed_publish: _Optional[_Iterable[str]] = ..., allowed_ingress: _Optional[_Iterable[_Union[IngressGrant, _Mapping]]] = ..., allow_ingress_documents: bool = ...) -> None: ...

class RegisterServiceRequest(_message.Message):
    __slots__ = ["command", "service", "target_url"]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    SERVICE_FIELD_NUMBER: _ClassVar[int]
    TARGET_URL_FIELD_NUMBER: _ClassVar[int]
    command: CommandBackend
    service: ServiceInfo
    target_url: str
    def __init__(self, service: _Optional[_Union[ServiceInfo, _Mapping]] = ..., target_url: _Optional[str] = ..., command: _Optional[_Union[CommandBackend, _Mapping]] = ...) -> None: ...

class RevocationsResponse(_message.Message):
    __slots__ = ["banned_peer_ids", "revocation_ids"]
    BANNED_PEER_IDS_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_IDS_FIELD_NUMBER: _ClassVar[int]
    banned_peer_ids: _containers.RepeatedScalarFieldContainer[str]
    revocation_ids: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, revocation_ids: _Optional[_Iterable[str]] = ..., banned_peer_ids: _Optional[_Iterable[str]] = ...) -> None: ...

class RouterGoAway(_message.Message):
    __slots__ = ["reason", "retry_after"]
    class Reason(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
        __slots__ = []
    DRAINING: RouterGoAway.Reason
    OVERLOADED: RouterGoAway.Reason
    REASON_FIELD_NUMBER: _ClassVar[int]
    REASON_UNSPECIFIED: RouterGoAway.Reason
    RETRY_AFTER_FIELD_NUMBER: _ClassVar[int]
    reason: RouterGoAway.Reason
    retry_after: _duration_pb2.Duration
    def __init__(self, reason: _Optional[_Union[RouterGoAway.Reason, str]] = ..., retry_after: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ...) -> None: ...

class RouterInfo(_message.Message):
    __slots__ = ["addresses", "connection_limit", "connections", "ingress_url", "labels", "peer_id"]
    class LabelsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    CONNECTIONS_FIELD_NUMBER: _ClassVar[int]
    CONNECTION_LIMIT_FIELD_NUMBER: _ClassVar[int]
    INGRESS_URL_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    addresses: _containers.RepeatedScalarFieldContainer[str]
    connection_limit: int
    connections: int
    ingress_url: str
    labels: _containers.ScalarMap[str, str]
    peer_id: str
    def __init__(self, peer_id: _Optional[str] = ..., addresses: _Optional[_Iterable[str]] = ..., labels: _Optional[_Mapping[str, str]] = ..., connections: _Optional[int] = ..., connection_limit: _Optional[int] = ..., ingress_url: _Optional[str] = ...) -> None: ...

class RouterLease(_message.Message):
    __slots__ = ["addresses", "connected_peers", "dht_size", "expire_time", "ingress_url", "last_renewal_time", "peer_id"]
    ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    CONNECTED_PEERS_FIELD_NUMBER: _ClassVar[int]
    DHT_SIZE_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    INGRESS_URL_FIELD_NUMBER: _ClassVar[int]
    LAST_RENEWAL_TIME_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    addresses: _containers.RepeatedScalarFieldContainer[str]
    connected_peers: _containers.RepeatedScalarFieldContainer[str]
    dht_size: int
    expire_time: _timestamp_pb2.Timestamp
    ingress_url: str
    last_renewal_time: _timestamp_pb2.Timestamp
    peer_id: str
    def __init__(self, peer_id: _Optional[str] = ..., addresses: _Optional[_Iterable[str]] = ..., last_renewal_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., connected_peers: _Optional[_Iterable[str]] = ..., dht_size: _Optional[int] = ..., ingress_url: _Optional[str] = ...) -> None: ...

class RouterLeaseRequest(_message.Message):
    __slots__ = ["addresses", "biscuit", "challenge_signature", "challenge_unix_ms", "connected_peers", "connection_limit", "connections", "dht_size", "ingress_url", "peer_id", "ttl"]
    ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    CONNECTED_PEERS_FIELD_NUMBER: _ClassVar[int]
    CONNECTIONS_FIELD_NUMBER: _ClassVar[int]
    CONNECTION_LIMIT_FIELD_NUMBER: _ClassVar[int]
    DHT_SIZE_FIELD_NUMBER: _ClassVar[int]
    INGRESS_URL_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    TTL_FIELD_NUMBER: _ClassVar[int]
    addresses: _containers.RepeatedScalarFieldContainer[str]
    biscuit: bytes
    challenge_signature: bytes
    challenge_unix_ms: int
    connected_peers: _containers.RepeatedScalarFieldContainer[str]
    connection_limit: int
    connections: int
    dht_size: int
    ingress_url: str
    peer_id: str
    ttl: _duration_pb2.Duration
    def __init__(self, peer_id: _Optional[str] = ..., addresses: _Optional[_Iterable[str]] = ..., biscuit: _Optional[bytes] = ..., connected_peers: _Optional[_Iterable[str]] = ..., dht_size: _Optional[int] = ..., challenge_unix_ms: _Optional[int] = ..., challenge_signature: _Optional[bytes] = ..., ttl: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., connections: _Optional[int] = ..., connection_limit: _Optional[int] = ..., ingress_url: _Optional[str] = ...) -> None: ...

class RouterLeaseResponse(_message.Message):
    __slots__ = ["error", "expire_time", "success"]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    error: str
    expire_time: _timestamp_pb2.Timestamp
    success: bool
    def __init__(self, success: bool = ..., error: _Optional[str] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class STSTokenRequest(_message.Message):
    __slots__ = ["audience", "biscuit", "challenge_signature", "challenge_unix_ms", "destination"]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    DESTINATION_FIELD_NUMBER: _ClassVar[int]
    audience: str
    biscuit: bytes
    challenge_signature: bytes
    challenge_unix_ms: int
    destination: str
    def __init__(self, biscuit: _Optional[bytes] = ..., destination: _Optional[str] = ..., audience: _Optional[str] = ..., challenge_unix_ms: _Optional[int] = ..., challenge_signature: _Optional[bytes] = ...) -> None: ...

class STSTokenResponse(_message.Message):
    __slots__ = ["expire_time", "jwt", "roles", "subject", "task_name"]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    JWT_FIELD_NUMBER: _ClassVar[int]
    ROLES_FIELD_NUMBER: _ClassVar[int]
    SUBJECT_FIELD_NUMBER: _ClassVar[int]
    TASK_NAME_FIELD_NUMBER: _ClassVar[int]
    expire_time: _timestamp_pb2.Timestamp
    jwt: str
    roles: _containers.RepeatedScalarFieldContainer[str]
    subject: str
    task_name: str
    def __init__(self, jwt: _Optional[str] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., subject: _Optional[str] = ..., roles: _Optional[_Iterable[str]] = ..., task_name: _Optional[str] = ...) -> None: ...

class ServiceInfo(_message.Message):
    __slots__ = ["description", "ingress", "name", "type"]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    INGRESS_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    TYPE_FIELD_NUMBER: _ClassVar[int]
    description: str
    ingress: ServiceIngress
    name: str
    type: ServiceType
    def __init__(self, type: _Optional[_Union[ServiceType, str]] = ..., name: _Optional[str] = ..., description: _Optional[str] = ..., ingress: _Optional[_Union[ServiceIngress, _Mapping]] = ...) -> None: ...

class ServiceIngress(_message.Message):
    __slots__ = ["allow", "auth_mode"]
    ALLOW_FIELD_NUMBER: _ClassVar[int]
    AUTH_MODE_FIELD_NUMBER: _ClassVar[int]
    allow: _containers.RepeatedScalarFieldContainer[str]
    auth_mode: IngressAuthMode
    def __init__(self, auth_mode: _Optional[_Union[IngressAuthMode, str]] = ..., allow: _Optional[_Iterable[str]] = ...) -> None: ...

class SetGatewayRouteRequest(_message.Message):
    __slots__ = ["active_model", "active_provider", "clear_override", "mode", "preference", "session_id"]
    ACTIVE_MODEL_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_PROVIDER_FIELD_NUMBER: _ClassVar[int]
    CLEAR_OVERRIDE_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    PREFERENCE_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    active_model: str
    active_provider: str
    clear_override: bool
    mode: GatewayMode
    preference: RoutePreference
    session_id: str
    def __init__(self, mode: _Optional[_Union[GatewayMode, str]] = ..., preference: _Optional[_Union[RoutePreference, str]] = ..., session_id: _Optional[str] = ..., active_provider: _Optional[str] = ..., active_model: _Optional[str] = ..., clear_override: bool = ...) -> None: ...

class SignedIngressDocuments(_message.Message):
    __slots__ = ["payload", "peer_signature"]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    PEER_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    payload: bytes
    peer_signature: bytes
    def __init__(self, payload: _Optional[bytes] = ..., peer_signature: _Optional[bytes] = ...) -> None: ...

class TaskAuthorizationRule(_message.Message):
    __slots__ = ["display_name", "expire_time", "name", "rules"]
    DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    RULES_FIELD_NUMBER: _ClassVar[int]
    display_name: str
    expire_time: _timestamp_pb2.Timestamp
    name: str
    rules: _containers.RepeatedCompositeFieldContainer[TaskRule]
    def __init__(self, name: _Optional[str] = ..., display_name: _Optional[str] = ..., rules: _Optional[_Iterable[_Union[TaskRule, _Mapping]]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class TaskOperation(_message.Message):
    __slots__ = ["allowed_methods", "allowed_paths", "allowed_permissions", "allowed_tools"]
    ALLOWED_METHODS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_PATHS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_PERMISSIONS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_TOOLS_FIELD_NUMBER: _ClassVar[int]
    allowed_methods: _containers.RepeatedScalarFieldContainer[str]
    allowed_paths: _containers.RepeatedScalarFieldContainer[str]
    allowed_permissions: _containers.RepeatedScalarFieldContainer[str]
    allowed_tools: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, allowed_tools: _Optional[_Iterable[str]] = ..., allowed_methods: _Optional[_Iterable[str]] = ..., allowed_paths: _Optional[_Iterable[str]] = ..., allowed_permissions: _Optional[_Iterable[str]] = ...) -> None: ...

class TaskRule(_message.Message):
    __slots__ = ["allowed_resources", "allowed_services", "description", "operation"]
    ALLOWED_RESOURCES_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_SERVICES_FIELD_NUMBER: _ClassVar[int]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    allowed_resources: _containers.RepeatedScalarFieldContainer[str]
    allowed_services: _containers.RepeatedScalarFieldContainer[str]
    description: str
    operation: TaskOperation
    def __init__(self, description: _Optional[str] = ..., allowed_services: _Optional[_Iterable[str]] = ..., operation: _Optional[_Union[TaskOperation, _Mapping]] = ..., allowed_resources: _Optional[_Iterable[str]] = ...) -> None: ...

class TokenExchangeRequest(_message.Message):
    __slots__ = ["challenge_signature", "challenge_unix_ms", "seal", "subject_token", "task_rule"]
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    SEAL_FIELD_NUMBER: _ClassVar[int]
    SUBJECT_TOKEN_FIELD_NUMBER: _ClassVar[int]
    TASK_RULE_FIELD_NUMBER: _ClassVar[int]
    challenge_signature: bytes
    challenge_unix_ms: int
    seal: bool
    subject_token: str
    task_rule: TaskAuthorizationRule
    def __init__(self, subject_token: _Optional[str] = ..., task_rule: _Optional[_Union[TaskAuthorizationRule, _Mapping]] = ..., seal: bool = ..., challenge_unix_ms: _Optional[int] = ..., challenge_signature: _Optional[bytes] = ...) -> None: ...

class TokenExchangeResponse(_message.Message):
    __slots__ = ["biscuit_token", "expire_time", "roles", "subject"]
    BISCUIT_TOKEN_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    ROLES_FIELD_NUMBER: _ClassVar[int]
    SUBJECT_FIELD_NUMBER: _ClassVar[int]
    biscuit_token: bytes
    expire_time: _timestamp_pb2.Timestamp
    roles: _containers.RepeatedScalarFieldContainer[str]
    subject: str
    def __init__(self, biscuit_token: _Optional[bytes] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., roles: _Optional[_Iterable[str]] = ..., subject: _Optional[str] = ...) -> None: ...

class TokenRefreshRequest(_message.Message):
    __slots__ = ["challenge_signature", "challenge_unix_ms", "jwt", "peer_id"]
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    JWT_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    challenge_signature: bytes
    challenge_unix_ms: int
    jwt: str
    peer_id: str
    def __init__(self, challenge_signature: _Optional[bytes] = ..., challenge_unix_ms: _Optional[int] = ..., peer_id: _Optional[str] = ..., jwt: _Optional[str] = ...) -> None: ...

class TokenRefreshResponse(_message.Message):
    __slots__ = ["biscuit_token", "error_message", "expire_time"]
    BISCUIT_TOKEN_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    biscuit_token: bytes
    error_message: str
    expire_time: _timestamp_pb2.Timestamp
    def __init__(self, biscuit_token: _Optional[bytes] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., error_message: _Optional[str] = ...) -> None: ...

class TokenRevokeRequest(_message.Message):
    __slots__ = ["peer_id"]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    peer_id: str
    def __init__(self, peer_id: _Optional[str] = ...) -> None: ...

class TokenRevokeResponse(_message.Message):
    __slots__ = ["error", "success"]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    error: str
    success: bool
    def __init__(self, success: bool = ..., error: _Optional[str] = ...) -> None: ...

class TrustedSigningKey(_message.Message):
    __slots__ = ["public_key", "receive_time"]
    PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    RECEIVE_TIME_FIELD_NUMBER: _ClassVar[int]
    public_key: bytes
    receive_time: _timestamp_pb2.Timestamp
    def __init__(self, public_key: _Optional[bytes] = ..., receive_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class User(_message.Message):
    __slots__ = ["create_time", "email", "id", "issuer", "role"]
    CREATE_TIME_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    ID_FIELD_NUMBER: _ClassVar[int]
    ISSUER_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    create_time: _timestamp_pb2.Timestamp
    email: str
    id: str
    issuer: str
    role: str
    def __init__(self, id: _Optional[str] = ..., issuer: _Optional[str] = ..., email: _Optional[str] = ..., role: _Optional[str] = ..., create_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class UserStatusResponse(_message.Message):
    __slots__ = ["active_routers", "bootstrap_tokens", "enrolled_nodes", "policy", "user"]
    ACTIVE_ROUTERS_FIELD_NUMBER: _ClassVar[int]
    BOOTSTRAP_TOKENS_FIELD_NUMBER: _ClassVar[int]
    ENROLLED_NODES_FIELD_NUMBER: _ClassVar[int]
    POLICY_FIELD_NUMBER: _ClassVar[int]
    USER_FIELD_NUMBER: _ClassVar[int]
    active_routers: _containers.RepeatedCompositeFieldContainer[RouterLease]
    bootstrap_tokens: _containers.RepeatedCompositeFieldContainer[BootstrapToken]
    enrolled_nodes: _containers.RepeatedCompositeFieldContainer[EnrolledNode]
    policy: PolicyConfig
    user: User
    def __init__(self, user: _Optional[_Union[User, _Mapping]] = ..., enrolled_nodes: _Optional[_Iterable[_Union[EnrolledNode, _Mapping]]] = ..., bootstrap_tokens: _Optional[_Iterable[_Union[BootstrapToken, _Mapping]]] = ..., active_routers: _Optional[_Iterable[_Union[RouterLease, _Mapping]]] = ..., policy: _Optional[_Union[PolicyConfig, _Mapping]] = ...) -> None: ...

class EnrollmentStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class ServiceType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class IngressAuthMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class EgressMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class ResponseInspection(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class GatewayMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class RoutePreference(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class ACPSessionStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class ACPEventKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []
