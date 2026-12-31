from google.protobuf import duration_pb2 as _duration_pb2
from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from typing import ClassVar as _ClassVar, Iterable as _Iterable, Mapping as _Mapping, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor
EGRESS_MODE_HTTP: EgressMode
EGRESS_MODE_TCP: EgressMode
ENROLLMENT_STATUS_APPROVED: EnrollmentStatus
ENROLLMENT_STATUS_PENDING: EnrollmentStatus
ENROLLMENT_STATUS_REJECTED: EnrollmentStatus
ENROLLMENT_STATUS_UNSPECIFIED: EnrollmentStatus
FLOW_ROLE_EXTERNAL_EGRESS: FlowRole
FLOW_ROLE_INTERNAL_CONTROL: FlowRole
FLOW_ROLE_PRIVATE_DATA: FlowRole
FLOW_ROLE_PRIVILEGED_WRITE: FlowRole
FLOW_ROLE_UNSPECIFIED: FlowRole
FLOW_ROLE_UNTRUSTED_INPUT: FlowRole
GATEWAY_MODE_BOTH: GatewayMode
GATEWAY_MODE_MESH: GatewayMode
GATEWAY_MODE_OFFLINE: GatewayMode
GATEWAY_MODE_PUBLIC: GatewayMode
GATEWAY_MODE_UNSPECIFIED: GatewayMode
HARDWARE_TIER_0_SILICON_INTERLOCK: HardwareTier
HARDWARE_TIER_1_SPLIT_ENCLAVE: HardwareTier
HARDWARE_TIER_2_SINGLE_ENCLAVE: HardwareTier
HARDWARE_TIER_3_HW_ROOTED_HOST: HardwareTier
HARDWARE_TIER_4_SOFTWARE_ONLY: HardwareTier
HARDWARE_TIER_UNSPECIFIED: HardwareTier
INGRESS_AUTH_MODE_EDGE: IngressAuthMode
INGRESS_AUTH_MODE_PASSTHROUGH: IngressAuthMode
INGRESS_AUTH_MODE_UNSPECIFIED: IngressAuthMode
NETWORK_STRATUM_0_CORE: NetworkStratum
NETWORK_STRATUM_1_EDGE: NetworkStratum
NETWORK_STRATUM_2_ENDPOINT: NetworkStratum
NETWORK_STRATUM_UNSPECIFIED: NetworkStratum
QUARANTINE_STATE_ACTIVE: QuarantineState
QUARANTINE_STATE_DEGRADED: QuarantineState
QUARANTINE_STATE_QUARANTINED: QuarantineState
QUARANTINE_STATE_UNSPECIFIED: QuarantineState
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

class ACPOperatorServiceInfo(_message.Message):
    __slots__ = ["allowed_roots", "detected_agents", "peer_id", "service_name", "sessions"]
    ALLOWED_ROOTS_FIELD_NUMBER: _ClassVar[int]
    DETECTED_AGENTS_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SERVICE_NAME_FIELD_NUMBER: _ClassVar[int]
    SESSIONS_FIELD_NUMBER: _ClassVar[int]
    allowed_roots: _containers.RepeatedScalarFieldContainer[str]
    detected_agents: _containers.RepeatedScalarFieldContainer[str]
    peer_id: str
    service_name: str
    sessions: _containers.RepeatedCompositeFieldContainer[ACPOperatorSessionSummary]
    def __init__(self, service_name: _Optional[str] = ..., peer_id: _Optional[str] = ..., allowed_roots: _Optional[_Iterable[str]] = ..., detected_agents: _Optional[_Iterable[str]] = ..., sessions: _Optional[_Iterable[_Union[ACPOperatorSessionSummary, _Mapping]]] = ...) -> None: ...

class ACPOperatorSessionSummary(_message.Message):
    __slots__ = ["agent_id", "cwd", "last_seq", "pending_permissions", "session_id", "status"]
    AGENT_ID_FIELD_NUMBER: _ClassVar[int]
    CWD_FIELD_NUMBER: _ClassVar[int]
    LAST_SEQ_FIELD_NUMBER: _ClassVar[int]
    PENDING_PERMISSIONS_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    agent_id: str
    cwd: str
    last_seq: int
    pending_permissions: int
    session_id: str
    status: str
    def __init__(self, session_id: _Optional[str] = ..., agent_id: _Optional[str] = ..., cwd: _Optional[str] = ..., status: _Optional[str] = ..., pending_permissions: _Optional[int] = ..., last_seq: _Optional[int] = ...) -> None: ...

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
    info: ACPOperatorServiceInfo
    peer_id: str
    service_name: str
    def __init__(self, service_name: _Optional[str] = ..., peer_id: _Optional[str] = ..., info: _Optional[_Union[ACPOperatorServiceInfo, _Mapping]] = ...) -> None: ...

class ACPStatusResponse(_message.Message):
    __slots__ = ["enabled", "services"]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    SERVICES_FIELD_NUMBER: _ClassVar[int]
    enabled: bool
    services: _containers.RepeatedCompositeFieldContainer[ACPOperatorServiceInfo]
    def __init__(self, enabled: bool = ..., services: _Optional[_Iterable[_Union[ACPOperatorServiceInfo, _Mapping]]] = ...) -> None: ...

class AWSAssumeRole(_message.Message):
    __slots__ = ["role_arn", "session_policy"]
    ROLE_ARN_FIELD_NUMBER: _ClassVar[int]
    SESSION_POLICY_FIELD_NUMBER: _ClassVar[int]
    role_arn: str
    session_policy: str
    def __init__(self, role_arn: _Optional[str] = ..., session_policy: _Optional[str] = ...) -> None: ...

class AdminApprovalBundle(_message.Message):
    __slots__ = ["action_digest", "approvals", "expire_time"]
    ACTION_DIGEST_FIELD_NUMBER: _ClassVar[int]
    APPROVALS_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    action_digest: bytes
    approvals: _containers.RepeatedCompositeFieldContainer[WebAuthnAdminApproval]
    expire_time: _timestamp_pb2.Timestamp
    def __init__(self, action_digest: _Optional[bytes] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., approvals: _Optional[_Iterable[_Union[WebAuthnAdminApproval, _Mapping]]] = ...) -> None: ...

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
    __slots__ = ["biscuit", "channel_binding_sig", "execution_tuple_quote", "live_taint_quote", "quorum_min_epoch", "target_service", "tuple_digest"]
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    CHANNEL_BINDING_SIG_FIELD_NUMBER: _ClassVar[int]
    EXECUTION_TUPLE_QUOTE_FIELD_NUMBER: _ClassVar[int]
    LIVE_TAINT_QUOTE_FIELD_NUMBER: _ClassVar[int]
    QUORUM_MIN_EPOCH_FIELD_NUMBER: _ClassVar[int]
    TARGET_SERVICE_FIELD_NUMBER: _ClassVar[int]
    TUPLE_DIGEST_FIELD_NUMBER: _ClassVar[int]
    biscuit: bytes
    channel_binding_sig: bytes
    execution_tuple_quote: HardwareEvidence
    live_taint_quote: bytes
    quorum_min_epoch: int
    target_service: str
    tuple_digest: bytes
    def __init__(self, biscuit: _Optional[bytes] = ..., target_service: _Optional[str] = ..., tuple_digest: _Optional[bytes] = ..., execution_tuple_quote: _Optional[_Union[HardwareEvidence, _Mapping]] = ..., channel_binding_sig: _Optional[bytes] = ..., quorum_min_epoch: _Optional[int] = ..., live_taint_quote: _Optional[bytes] = ...) -> None: ...

class AuthResponse(_message.Message):
    __slots__ = ["biscuit", "channel_binding_sig", "error", "execution_tuple_quote", "live_taint_quote", "quorum_min_epoch", "success", "tuple_digest"]
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    CHANNEL_BINDING_SIG_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    EXECUTION_TUPLE_QUOTE_FIELD_NUMBER: _ClassVar[int]
    LIVE_TAINT_QUOTE_FIELD_NUMBER: _ClassVar[int]
    QUORUM_MIN_EPOCH_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    TUPLE_DIGEST_FIELD_NUMBER: _ClassVar[int]
    biscuit: bytes
    channel_binding_sig: bytes
    error: str
    execution_tuple_quote: HardwareEvidence
    live_taint_quote: bytes
    quorum_min_epoch: int
    success: bool
    tuple_digest: bytes
    def __init__(self, success: bool = ..., error: _Optional[str] = ..., biscuit: _Optional[bytes] = ..., tuple_digest: _Optional[bytes] = ..., execution_tuple_quote: _Optional[_Union[HardwareEvidence, _Mapping]] = ..., channel_binding_sig: _Optional[bytes] = ..., quorum_min_epoch: _Optional[int] = ..., live_taint_quote: _Optional[bytes] = ...) -> None: ...

class BindWrapSessionPIDRequest(_message.Message):
    __slots__ = ["pid"]
    PID_FIELD_NUMBER: _ClassVar[int]
    pid: int
    def __init__(self, pid: _Optional[int] = ...) -> None: ...

class BootstrapEnrollRequest(_message.Message):
    __slots__ = ["bootstrap_token", "challenge_signature", "challenge_unix_ms", "clone_gen", "hardware_evidence", "labels", "peer_id", "public_key", "quorum_min_epoch", "requested_role"]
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
    CLONE_GEN_FIELD_NUMBER: _ClassVar[int]
    HARDWARE_EVIDENCE_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    QUORUM_MIN_EPOCH_FIELD_NUMBER: _ClassVar[int]
    REQUESTED_ROLE_FIELD_NUMBER: _ClassVar[int]
    bootstrap_token: str
    challenge_signature: bytes
    challenge_unix_ms: int
    clone_gen: bytes
    hardware_evidence: HardwareEvidence
    labels: _containers.ScalarMap[str, str]
    peer_id: str
    public_key: bytes
    quorum_min_epoch: int
    requested_role: str
    def __init__(self, bootstrap_token: _Optional[str] = ..., peer_id: _Optional[str] = ..., public_key: _Optional[bytes] = ..., requested_role: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., challenge_unix_ms: _Optional[int] = ..., challenge_signature: _Optional[bytes] = ..., hardware_evidence: _Optional[_Union[HardwareEvidence, _Mapping]] = ..., quorum_min_epoch: _Optional[int] = ..., clone_gen: _Optional[bytes] = ...) -> None: ...

class BootstrapEnrollResponse(_message.Message):
    __slots__ = ["biscuit_token", "control_plane_public_key", "error_message", "expire_time", "initial_key_set", "poll_interval_seconds", "quorum_epoch", "roughtime", "router_addresses", "status"]
    BISCUIT_TOKEN_FIELD_NUMBER: _ClassVar[int]
    CONTROL_PLANE_PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    INITIAL_KEY_SET_FIELD_NUMBER: _ClassVar[int]
    POLL_INTERVAL_SECONDS_FIELD_NUMBER: _ClassVar[int]
    QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    ROUGHTIME_FIELD_NUMBER: _ClassVar[int]
    ROUTER_ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    biscuit_token: bytes
    control_plane_public_key: bytes
    error_message: str
    expire_time: _timestamp_pb2.Timestamp
    initial_key_set: KeysResponse
    poll_interval_seconds: int
    quorum_epoch: int
    roughtime: RoughtimeAnchor
    router_addresses: _containers.RepeatedScalarFieldContainer[str]
    status: EnrollmentStatus
    def __init__(self, status: _Optional[_Union[EnrollmentStatus, str]] = ..., biscuit_token: _Optional[bytes] = ..., poll_interval_seconds: _Optional[int] = ..., error_message: _Optional[str] = ..., control_plane_public_key: _Optional[bytes] = ..., router_addresses: _Optional[_Iterable[str]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., quorum_epoch: _Optional[int] = ..., roughtime: _Optional[_Union[RoughtimeAnchor, _Mapping]] = ..., initial_key_set: _Optional[_Union[KeysResponse, _Mapping]] = ...) -> None: ...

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
    __slots__ = ["audience", "banned_peer_ids", "client_id", "directory", "kademlia_epoch_salt", "oidc_issuer", "quorum_epoch", "revocation_head_hash", "revocation_head_seq", "roughtime", "router_addresses", "routers", "sign_time", "signature", "signing_key_id", "transparency_receipt"]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    BANNED_PEER_IDS_FIELD_NUMBER: _ClassVar[int]
    CLIENT_ID_FIELD_NUMBER: _ClassVar[int]
    DIRECTORY_FIELD_NUMBER: _ClassVar[int]
    KADEMLIA_EPOCH_SALT_FIELD_NUMBER: _ClassVar[int]
    OIDC_ISSUER_FIELD_NUMBER: _ClassVar[int]
    QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_HEAD_HASH_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_HEAD_SEQ_FIELD_NUMBER: _ClassVar[int]
    ROUGHTIME_FIELD_NUMBER: _ClassVar[int]
    ROUTERS_FIELD_NUMBER: _ClassVar[int]
    ROUTER_ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    SIGNING_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    SIGN_TIME_FIELD_NUMBER: _ClassVar[int]
    TRANSPARENCY_RECEIPT_FIELD_NUMBER: _ClassVar[int]
    audience: str
    banned_peer_ids: _containers.RepeatedScalarFieldContainer[str]
    client_id: str
    directory: DirectoryParameters
    kademlia_epoch_salt: bytes
    oidc_issuer: str
    quorum_epoch: int
    revocation_head_hash: bytes
    revocation_head_seq: int
    roughtime: RoughtimeAnchor
    router_addresses: _containers.RepeatedScalarFieldContainer[str]
    routers: _containers.RepeatedCompositeFieldContainer[RouterInfo]
    sign_time: _timestamp_pb2.Timestamp
    signature: bytes
    signing_key_id: int
    transparency_receipt: TransparencyReceipt
    def __init__(self, oidc_issuer: _Optional[str] = ..., client_id: _Optional[str] = ..., audience: _Optional[str] = ..., router_addresses: _Optional[_Iterable[str]] = ..., banned_peer_ids: _Optional[_Iterable[str]] = ..., routers: _Optional[_Iterable[_Union[RouterInfo, _Mapping]]] = ..., directory: _Optional[_Union[DirectoryParameters, _Mapping]] = ..., quorum_epoch: _Optional[int] = ..., kademlia_epoch_salt: _Optional[bytes] = ..., signing_key_id: _Optional[int] = ..., signature: _Optional[bytes] = ..., revocation_head_seq: _Optional[int] = ..., revocation_head_hash: _Optional[bytes] = ..., roughtime: _Optional[_Union[RoughtimeAnchor, _Mapping]] = ..., transparency_receipt: _Optional[_Union[TransparencyReceipt, _Mapping]] = ..., sign_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class Cosignature(_message.Message):
    __slots__ = ["peer_id", "signature"]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    peer_id: str
    signature: bytes
    def __init__(self, peer_id: _Optional[str] = ..., signature: _Optional[bytes] = ...) -> None: ...

class CreateWrapSessionRequest(_message.Message):
    __slots__ = ["allow_public_override", "client", "cwd", "enable_proxy", "mode", "pid", "pinned_model", "pinned_provider", "restrict_remote_mcp"]
    ALLOW_PUBLIC_OVERRIDE_FIELD_NUMBER: _ClassVar[int]
    CLIENT_FIELD_NUMBER: _ClassVar[int]
    CWD_FIELD_NUMBER: _ClassVar[int]
    ENABLE_PROXY_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    PID_FIELD_NUMBER: _ClassVar[int]
    PINNED_MODEL_FIELD_NUMBER: _ClassVar[int]
    PINNED_PROVIDER_FIELD_NUMBER: _ClassVar[int]
    RESTRICT_REMOTE_MCP_FIELD_NUMBER: _ClassVar[int]
    allow_public_override: bool
    client: str
    cwd: str
    enable_proxy: bool
    mode: GatewayMode
    pid: int
    pinned_model: str
    pinned_provider: str
    restrict_remote_mcp: bool
    def __init__(self, client: _Optional[str] = ..., cwd: _Optional[str] = ..., pid: _Optional[int] = ..., mode: _Optional[_Union[GatewayMode, str]] = ..., pinned_provider: _Optional[str] = ..., pinned_model: _Optional[str] = ..., enable_proxy: bool = ..., allow_public_override: bool = ..., restrict_remote_mcp: bool = ...) -> None: ...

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
    __slots__ = ["caller_nonce", "epoch", "peer_id"]
    CALLER_NONCE_FIELD_NUMBER: _ClassVar[int]
    EPOCH_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    caller_nonce: bytes
    epoch: int
    peer_id: str
    def __init__(self, peer_id: _Optional[str] = ..., caller_nonce: _Optional[bytes] = ..., epoch: _Optional[int] = ...) -> None: ...

class DirectoryFindProviders(_message.Message):
    __slots__ = ["caller_nonce", "epoch", "key", "limit"]
    CALLER_NONCE_FIELD_NUMBER: _ClassVar[int]
    EPOCH_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    caller_nonce: bytes
    epoch: int
    key: bytes
    limit: int
    def __init__(self, key: _Optional[bytes] = ..., limit: _Optional[int] = ..., caller_nonce: _Optional[bytes] = ..., epoch: _Optional[int] = ...) -> None: ...

class DirectoryParameters(_message.Message):
    __slots__ = ["max_partition_horizon", "max_per_hw_family", "max_per_operator", "min_domains", "min_partition_domains", "min_partition_stratum0", "quorum_r", "quorum_w", "record_ttl", "replication", "reprovide_interval"]
    MAX_PARTITION_HORIZON_FIELD_NUMBER: _ClassVar[int]
    MAX_PER_HW_FAMILY_FIELD_NUMBER: _ClassVar[int]
    MAX_PER_OPERATOR_FIELD_NUMBER: _ClassVar[int]
    MIN_DOMAINS_FIELD_NUMBER: _ClassVar[int]
    MIN_PARTITION_DOMAINS_FIELD_NUMBER: _ClassVar[int]
    MIN_PARTITION_STRATUM0_FIELD_NUMBER: _ClassVar[int]
    QUORUM_R_FIELD_NUMBER: _ClassVar[int]
    QUORUM_W_FIELD_NUMBER: _ClassVar[int]
    RECORD_TTL_FIELD_NUMBER: _ClassVar[int]
    REPLICATION_FIELD_NUMBER: _ClassVar[int]
    REPROVIDE_INTERVAL_FIELD_NUMBER: _ClassVar[int]
    max_partition_horizon: _duration_pb2.Duration
    max_per_hw_family: int
    max_per_operator: int
    min_domains: int
    min_partition_domains: int
    min_partition_stratum0: int
    quorum_r: int
    quorum_w: int
    record_ttl: _duration_pb2.Duration
    replication: int
    reprovide_interval: _duration_pb2.Duration
    def __init__(self, replication: _Optional[int] = ..., reprovide_interval: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., record_ttl: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., quorum_w: _Optional[int] = ..., quorum_r: _Optional[int] = ..., max_per_hw_family: _Optional[int] = ..., max_per_operator: _Optional[int] = ..., min_domains: _Optional[int] = ..., max_partition_horizon: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., min_partition_stratum0: _Optional[int] = ..., min_partition_domains: _Optional[int] = ...) -> None: ...

class DirectoryPlacementReceipt(_message.Message):
    __slots__ = ["accept_time", "effective_expire_time", "epoch", "key", "provider_peer_id", "record_digest", "record_seq_no", "router_peer_id", "signature"]
    ACCEPT_TIME_FIELD_NUMBER: _ClassVar[int]
    EFFECTIVE_EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    EPOCH_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    RECORD_DIGEST_FIELD_NUMBER: _ClassVar[int]
    RECORD_SEQ_NO_FIELD_NUMBER: _ClassVar[int]
    ROUTER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    accept_time: _timestamp_pb2.Timestamp
    effective_expire_time: _timestamp_pb2.Timestamp
    epoch: int
    key: bytes
    provider_peer_id: str
    record_digest: bytes
    record_seq_no: int
    router_peer_id: str
    signature: bytes
    def __init__(self, router_peer_id: _Optional[str] = ..., key: _Optional[bytes] = ..., provider_peer_id: _Optional[str] = ..., record_seq_no: _Optional[int] = ..., epoch: _Optional[int] = ..., accept_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., signature: _Optional[bytes] = ..., record_digest: _Optional[bytes] = ..., effective_expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class DirectoryProvide(_message.Message):
    __slots__ = ["addrs", "documents", "ingress", "key", "provider", "service", "signed_record"]
    ADDRS_FIELD_NUMBER: _ClassVar[int]
    DOCUMENTS_FIELD_NUMBER: _ClassVar[int]
    INGRESS_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    SERVICE_FIELD_NUMBER: _ClassVar[int]
    SIGNED_RECORD_FIELD_NUMBER: _ClassVar[int]
    addrs: _containers.RepeatedScalarFieldContainer[str]
    documents: SignedIngressDocuments
    ingress: ServiceIngress
    key: bytes
    provider: str
    service: str
    signed_record: SignedProviderRecord
    def __init__(self, key: _Optional[bytes] = ..., addrs: _Optional[_Iterable[str]] = ..., provider: _Optional[str] = ..., service: _Optional[str] = ..., ingress: _Optional[_Union[ServiceIngress, _Mapping]] = ..., documents: _Optional[_Union[SignedIngressDocuments, _Mapping]] = ..., signed_record: _Optional[_Union[SignedProviderRecord, _Mapping]] = ...) -> None: ...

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
    __slots__ = ["error", "peer", "placement_receipt", "providers", "signed_answer"]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    PEER_FIELD_NUMBER: _ClassVar[int]
    PLACEMENT_RECEIPT_FIELD_NUMBER: _ClassVar[int]
    PROVIDERS_FIELD_NUMBER: _ClassVar[int]
    SIGNED_ANSWER_FIELD_NUMBER: _ClassVar[int]
    error: str
    peer: PeerRecord
    placement_receipt: DirectoryPlacementReceipt
    providers: _containers.RepeatedCompositeFieldContainer[PeerRecord]
    signed_answer: SignedDirectoryAnswer
    def __init__(self, providers: _Optional[_Iterable[_Union[PeerRecord, _Mapping]]] = ..., peer: _Optional[_Union[PeerRecord, _Mapping]] = ..., error: _Optional[str] = ..., placement_receipt: _Optional[_Union[DirectoryPlacementReceipt, _Mapping]] = ..., signed_answer: _Optional[_Union[SignedDirectoryAnswer, _Mapping]] = ...) -> None: ...

class DirectoryWithdraw(_message.Message):
    __slots__ = ["key", "provider", "signed_withdrawal"]
    KEY_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    SIGNED_WITHDRAWAL_FIELD_NUMBER: _ClassVar[int]
    key: bytes
    provider: str
    signed_withdrawal: SignedWithdrawal
    def __init__(self, key: _Optional[bytes] = ..., provider: _Optional[str] = ..., signed_withdrawal: _Optional[_Union[SignedWithdrawal, _Mapping]] = ...) -> None: ...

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
    __slots__ = ["broker", "credential", "flow_roles", "forward_context", "ingress_documents", "inspection", "min_hw_tier", "min_server_hw_tier", "mode", "name", "ports", "preserve_host", "required_hw_caps", "required_server_hw_caps", "served_by", "signing", "taint_labels", "target_url", "transforms"]
    BROKER_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    FLOW_ROLES_FIELD_NUMBER: _ClassVar[int]
    FORWARD_CONTEXT_FIELD_NUMBER: _ClassVar[int]
    INGRESS_DOCUMENTS_FIELD_NUMBER: _ClassVar[int]
    INSPECTION_FIELD_NUMBER: _ClassVar[int]
    MIN_HW_TIER_FIELD_NUMBER: _ClassVar[int]
    MIN_SERVER_HW_TIER_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    PORTS_FIELD_NUMBER: _ClassVar[int]
    PRESERVE_HOST_FIELD_NUMBER: _ClassVar[int]
    REQUIRED_HW_CAPS_FIELD_NUMBER: _ClassVar[int]
    REQUIRED_SERVER_HW_CAPS_FIELD_NUMBER: _ClassVar[int]
    SERVED_BY_FIELD_NUMBER: _ClassVar[int]
    SIGNING_FIELD_NUMBER: _ClassVar[int]
    TAINT_LABELS_FIELD_NUMBER: _ClassVar[int]
    TARGET_URL_FIELD_NUMBER: _ClassVar[int]
    TRANSFORMS_FIELD_NUMBER: _ClassVar[int]
    broker: CredentialBroker
    credential: str
    flow_roles: _containers.RepeatedScalarFieldContainer[FlowRole]
    forward_context: bool
    ingress_documents: _containers.RepeatedCompositeFieldContainer[EgressIngressDocument]
    inspection: Inspection
    min_hw_tier: HardwareTier
    min_server_hw_tier: HardwareTier
    mode: EgressMode
    name: str
    ports: _containers.RepeatedScalarFieldContainer[int]
    preserve_host: bool
    required_hw_caps: int
    required_server_hw_caps: int
    served_by: _containers.RepeatedScalarFieldContainer[str]
    signing: HTTPMessageSignature
    taint_labels: _containers.RepeatedScalarFieldContainer[str]
    target_url: str
    transforms: _containers.RepeatedCompositeFieldContainer[EgressTransform]
    def __init__(self, name: _Optional[str] = ..., target_url: _Optional[str] = ..., credential: _Optional[str] = ..., served_by: _Optional[_Iterable[str]] = ..., broker: _Optional[_Union[CredentialBroker, _Mapping]] = ..., inspection: _Optional[_Union[Inspection, _Mapping]] = ..., mode: _Optional[_Union[EgressMode, str]] = ..., ports: _Optional[_Iterable[int]] = ..., preserve_host: bool = ..., forward_context: bool = ..., signing: _Optional[_Union[HTTPMessageSignature, _Mapping]] = ..., transforms: _Optional[_Iterable[_Union[EgressTransform, _Mapping]]] = ..., ingress_documents: _Optional[_Iterable[_Union[EgressIngressDocument, _Mapping]]] = ..., min_hw_tier: _Optional[_Union[HardwareTier, str]] = ..., min_server_hw_tier: _Optional[_Union[HardwareTier, str]] = ..., flow_roles: _Optional[_Iterable[_Union[FlowRole, str]]] = ..., taint_labels: _Optional[_Iterable[str]] = ..., required_hw_caps: _Optional[int] = ..., required_server_hw_caps: _Optional[int] = ...) -> None: ...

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
    __slots__ = ["challenge_signature", "challenge_unix_ms", "clone_gen", "hardware_evidence", "jwt", "labels", "peer_id", "public_key", "quorum_min_epoch", "requested_role"]
    class LabelsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    CLONE_GEN_FIELD_NUMBER: _ClassVar[int]
    HARDWARE_EVIDENCE_FIELD_NUMBER: _ClassVar[int]
    JWT_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    QUORUM_MIN_EPOCH_FIELD_NUMBER: _ClassVar[int]
    REQUESTED_ROLE_FIELD_NUMBER: _ClassVar[int]
    challenge_signature: bytes
    challenge_unix_ms: int
    clone_gen: bytes
    hardware_evidence: HardwareEvidence
    jwt: str
    labels: _containers.ScalarMap[str, str]
    peer_id: str
    public_key: bytes
    quorum_min_epoch: int
    requested_role: str
    def __init__(self, jwt: _Optional[str] = ..., peer_id: _Optional[str] = ..., public_key: _Optional[bytes] = ..., requested_role: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., challenge_unix_ms: _Optional[int] = ..., challenge_signature: _Optional[bytes] = ..., hardware_evidence: _Optional[_Union[HardwareEvidence, _Mapping]] = ..., quorum_min_epoch: _Optional[int] = ..., clone_gen: _Optional[bytes] = ...) -> None: ...

class EnrollResponse(_message.Message):
    __slots__ = ["biscuit_token", "control_plane_public_key", "error_message", "expire_time", "initial_key_set", "quorum_epoch", "roughtime", "router_addresses"]
    BISCUIT_TOKEN_FIELD_NUMBER: _ClassVar[int]
    CONTROL_PLANE_PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    INITIAL_KEY_SET_FIELD_NUMBER: _ClassVar[int]
    QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    ROUGHTIME_FIELD_NUMBER: _ClassVar[int]
    ROUTER_ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    biscuit_token: bytes
    control_plane_public_key: bytes
    error_message: str
    expire_time: _timestamp_pb2.Timestamp
    initial_key_set: KeysResponse
    quorum_epoch: int
    roughtime: RoughtimeAnchor
    router_addresses: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, biscuit_token: _Optional[bytes] = ..., error_message: _Optional[str] = ..., control_plane_public_key: _Optional[bytes] = ..., router_addresses: _Optional[_Iterable[str]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., quorum_epoch: _Optional[int] = ..., roughtime: _Optional[_Union[RoughtimeAnchor, _Mapping]] = ..., initial_key_set: _Optional[_Union[KeysResponse, _Mapping]] = ...) -> None: ...

class EnrolledNode(_message.Message):
    __slots__ = ["auditor_tier_floor", "autonomous_recovery", "banned", "claims_json", "enroll_time", "enrollment_type", "ephemeral", "expire_time", "hw_attested_time", "hw_cap_mask", "hw_family", "hw_key_hash", "hw_tier", "labels", "owner_id", "peer_id", "quarantine_state", "role", "tuple_digest"]
    class LabelsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    AUDITOR_TIER_FLOOR_FIELD_NUMBER: _ClassVar[int]
    AUTONOMOUS_RECOVERY_FIELD_NUMBER: _ClassVar[int]
    BANNED_FIELD_NUMBER: _ClassVar[int]
    CLAIMS_JSON_FIELD_NUMBER: _ClassVar[int]
    ENROLLMENT_TYPE_FIELD_NUMBER: _ClassVar[int]
    ENROLL_TIME_FIELD_NUMBER: _ClassVar[int]
    EPHEMERAL_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    HW_ATTESTED_TIME_FIELD_NUMBER: _ClassVar[int]
    HW_CAP_MASK_FIELD_NUMBER: _ClassVar[int]
    HW_FAMILY_FIELD_NUMBER: _ClassVar[int]
    HW_KEY_HASH_FIELD_NUMBER: _ClassVar[int]
    HW_TIER_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    OWNER_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    QUARANTINE_STATE_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    TUPLE_DIGEST_FIELD_NUMBER: _ClassVar[int]
    auditor_tier_floor: HardwareTier
    autonomous_recovery: bool
    banned: bool
    claims_json: str
    enroll_time: _timestamp_pb2.Timestamp
    enrollment_type: str
    ephemeral: bool
    expire_time: _timestamp_pb2.Timestamp
    hw_attested_time: _timestamp_pb2.Timestamp
    hw_cap_mask: int
    hw_family: str
    hw_key_hash: bytes
    hw_tier: HardwareTier
    labels: _containers.ScalarMap[str, str]
    owner_id: str
    peer_id: str
    quarantine_state: QuarantineState
    role: str
    tuple_digest: bytes
    def __init__(self, peer_id: _Optional[str] = ..., role: _Optional[str] = ..., enrollment_type: _Optional[str] = ..., claims_json: _Optional[str] = ..., owner_id: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., enroll_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., banned: bool = ..., autonomous_recovery: bool = ..., ephemeral: bool = ..., hw_tier: _Optional[_Union[HardwareTier, str]] = ..., hw_family: _Optional[str] = ..., hw_key_hash: _Optional[bytes] = ..., tuple_digest: _Optional[bytes] = ..., hw_attested_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., hw_cap_mask: _Optional[int] = ..., auditor_tier_floor: _Optional[_Union[HardwareTier, str]] = ..., quarantine_state: _Optional[_Union[QuarantineState, str]] = ...) -> None: ...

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

class EventWatermarkReceipt(_message.Message):
    __slots__ = ["ack_time", "event_hash", "quorum_epoch", "router_peer_id", "seq_no", "signature"]
    ACK_TIME_FIELD_NUMBER: _ClassVar[int]
    EVENT_HASH_FIELD_NUMBER: _ClassVar[int]
    QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    ROUTER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SEQ_NO_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    ack_time: _timestamp_pb2.Timestamp
    event_hash: bytes
    quorum_epoch: int
    router_peer_id: str
    seq_no: int
    signature: bytes
    def __init__(self, router_peer_id: _Optional[str] = ..., quorum_epoch: _Optional[int] = ..., seq_no: _Optional[int] = ..., event_hash: _Optional[bytes] = ..., ack_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., signature: _Optional[bytes] = ...) -> None: ...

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

class FIDO2Evidence(_message.Message):
    __slots__ = ["attestation_object", "client_data_json", "credential_id", "user_verified"]
    ATTESTATION_OBJECT_FIELD_NUMBER: _ClassVar[int]
    CLIENT_DATA_JSON_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    USER_VERIFIED_FIELD_NUMBER: _ClassVar[int]
    attestation_object: bytes
    client_data_json: bytes
    credential_id: bytes
    user_verified: bool
    def __init__(self, attestation_object: _Optional[bytes] = ..., client_data_json: _Optional[bytes] = ..., credential_id: _Optional[bytes] = ..., user_verified: bool = ...) -> None: ...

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

class HardwareEvidence(_message.Message):
    __slots__ = ["binding_nonce", "fido2", "hw_key_algorithm", "hw_public_key", "mobile_key", "nitro", "open_dice", "piv", "sev_snp", "tdx", "tpm2", "tuple_digest"]
    BINDING_NONCE_FIELD_NUMBER: _ClassVar[int]
    FIDO2_FIELD_NUMBER: _ClassVar[int]
    HW_KEY_ALGORITHM_FIELD_NUMBER: _ClassVar[int]
    HW_PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    MOBILE_KEY_FIELD_NUMBER: _ClassVar[int]
    NITRO_FIELD_NUMBER: _ClassVar[int]
    OPEN_DICE_FIELD_NUMBER: _ClassVar[int]
    PIV_FIELD_NUMBER: _ClassVar[int]
    SEV_SNP_FIELD_NUMBER: _ClassVar[int]
    TDX_FIELD_NUMBER: _ClassVar[int]
    TPM2_FIELD_NUMBER: _ClassVar[int]
    TUPLE_DIGEST_FIELD_NUMBER: _ClassVar[int]
    binding_nonce: bytes
    fido2: FIDO2Evidence
    hw_key_algorithm: str
    hw_public_key: bytes
    mobile_key: MobileKeyAttestation
    nitro: NitroEvidence
    open_dice: OpenDICEEvidence
    piv: PIVEvidence
    sev_snp: SEVSNPEvidence
    tdx: TDXEvidence
    tpm2: TPM2Evidence
    tuple_digest: bytes
    def __init__(self, binding_nonce: _Optional[bytes] = ..., hw_public_key: _Optional[bytes] = ..., hw_key_algorithm: _Optional[str] = ..., tuple_digest: _Optional[bytes] = ..., sev_snp: _Optional[_Union[SEVSNPEvidence, _Mapping]] = ..., tdx: _Optional[_Union[TDXEvidence, _Mapping]] = ..., nitro: _Optional[_Union[NitroEvidence, _Mapping]] = ..., open_dice: _Optional[_Union[OpenDICEEvidence, _Mapping]] = ..., tpm2: _Optional[_Union[TPM2Evidence, _Mapping]] = ..., fido2: _Optional[_Union[FIDO2Evidence, _Mapping]] = ..., piv: _Optional[_Union[PIVEvidence, _Mapping]] = ..., mobile_key: _Optional[_Union[MobileKeyAttestation, _Mapping]] = ...) -> None: ...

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

class IntermediateIssuerCert(_message.Message):
    __slots__ = ["algorithm", "expire_time", "key_id", "not_before_time", "parent_root_key_id", "parent_signature", "public_key", "scope"]
    ALGORITHM_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    KEY_ID_FIELD_NUMBER: _ClassVar[int]
    NOT_BEFORE_TIME_FIELD_NUMBER: _ClassVar[int]
    PARENT_ROOT_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    PARENT_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    SCOPE_FIELD_NUMBER: _ClassVar[int]
    algorithm: str
    expire_time: _timestamp_pb2.Timestamp
    key_id: int
    not_before_time: _timestamp_pb2.Timestamp
    parent_root_key_id: int
    parent_signature: bytes
    public_key: bytes
    scope: IssuerScopeConstraints
    def __init__(self, key_id: _Optional[int] = ..., algorithm: _Optional[str] = ..., public_key: _Optional[bytes] = ..., scope: _Optional[_Union[IssuerScopeConstraints, _Mapping]] = ..., not_before_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., parent_root_key_id: _Optional[int] = ..., parent_signature: _Optional[bytes] = ...) -> None: ...

class IssuerScopeConstraints(_message.Message):
    __slots__ = ["allow_declassifier_key", "allow_stratum_claim", "allowed_claim_issuers", "allowed_hw_caps_mask", "allowed_label_patterns", "allowed_roles", "forbidden_roles", "max_assured_hw_tier", "max_token_ttl"]
    ALLOWED_CLAIM_ISSUERS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_HW_CAPS_MASK_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_LABEL_PATTERNS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_ROLES_FIELD_NUMBER: _ClassVar[int]
    ALLOW_DECLASSIFIER_KEY_FIELD_NUMBER: _ClassVar[int]
    ALLOW_STRATUM_CLAIM_FIELD_NUMBER: _ClassVar[int]
    FORBIDDEN_ROLES_FIELD_NUMBER: _ClassVar[int]
    MAX_ASSURED_HW_TIER_FIELD_NUMBER: _ClassVar[int]
    MAX_TOKEN_TTL_FIELD_NUMBER: _ClassVar[int]
    allow_declassifier_key: bool
    allow_stratum_claim: bool
    allowed_claim_issuers: _containers.RepeatedScalarFieldContainer[str]
    allowed_hw_caps_mask: int
    allowed_label_patterns: _containers.RepeatedScalarFieldContainer[str]
    allowed_roles: _containers.RepeatedScalarFieldContainer[str]
    forbidden_roles: _containers.RepeatedScalarFieldContainer[str]
    max_assured_hw_tier: HardwareTier
    max_token_ttl: _duration_pb2.Duration
    def __init__(self, allowed_roles: _Optional[_Iterable[str]] = ..., forbidden_roles: _Optional[_Iterable[str]] = ..., max_token_ttl: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., max_assured_hw_tier: _Optional[_Union[HardwareTier, str]] = ..., allowed_label_patterns: _Optional[_Iterable[str]] = ..., allowed_hw_caps_mask: _Optional[int] = ..., allow_declassifier_key: bool = ..., allow_stratum_claim: bool = ..., allowed_claim_issuers: _Optional[_Iterable[str]] = ...) -> None: ...

class KeysResponse(_message.Message):
    __slots__ = ["domain_attestation", "intermediate_certs", "public_keys", "quorum_epoch", "revoked_intermediate_key_ids", "root_keys", "roughtime", "sign_time", "signatures", "threshold_signature", "threshold_signing_key_id", "transparency_receipt", "trusted_third_party_keys"]
    DOMAIN_ATTESTATION_FIELD_NUMBER: _ClassVar[int]
    INTERMEDIATE_CERTS_FIELD_NUMBER: _ClassVar[int]
    PUBLIC_KEYS_FIELD_NUMBER: _ClassVar[int]
    QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    REVOKED_INTERMEDIATE_KEY_IDS_FIELD_NUMBER: _ClassVar[int]
    ROOT_KEYS_FIELD_NUMBER: _ClassVar[int]
    ROUGHTIME_FIELD_NUMBER: _ClassVar[int]
    SIGNATURES_FIELD_NUMBER: _ClassVar[int]
    SIGN_TIME_FIELD_NUMBER: _ClassVar[int]
    THRESHOLD_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    THRESHOLD_SIGNING_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    TRANSPARENCY_RECEIPT_FIELD_NUMBER: _ClassVar[int]
    TRUSTED_THIRD_PARTY_KEYS_FIELD_NUMBER: _ClassVar[int]
    domain_attestation: MultiDomainAttestationProof
    intermediate_certs: _containers.RepeatedCompositeFieldContainer[IntermediateIssuerCert]
    public_keys: _containers.RepeatedScalarFieldContainer[bytes]
    quorum_epoch: int
    revoked_intermediate_key_ids: _containers.RepeatedScalarFieldContainer[int]
    root_keys: _containers.RepeatedCompositeFieldContainer[RootKeyEntry]
    roughtime: RoughtimeAnchor
    sign_time: _timestamp_pb2.Timestamp
    signatures: _containers.RepeatedScalarFieldContainer[bytes]
    threshold_signature: bytes
    threshold_signing_key_id: int
    transparency_receipt: TransparencyReceipt
    trusted_third_party_keys: _containers.RepeatedCompositeFieldContainer[ThirdPartyVerifierKey]
    def __init__(self, public_keys: _Optional[_Iterable[bytes]] = ..., sign_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., signatures: _Optional[_Iterable[bytes]] = ..., quorum_epoch: _Optional[int] = ..., root_keys: _Optional[_Iterable[_Union[RootKeyEntry, _Mapping]]] = ..., intermediate_certs: _Optional[_Iterable[_Union[IntermediateIssuerCert, _Mapping]]] = ..., revoked_intermediate_key_ids: _Optional[_Iterable[int]] = ..., domain_attestation: _Optional[_Union[MultiDomainAttestationProof, _Mapping]] = ..., transparency_receipt: _Optional[_Union[TransparencyReceipt, _Mapping]] = ..., roughtime: _Optional[_Union[RoughtimeAnchor, _Mapping]] = ..., trusted_third_party_keys: _Optional[_Iterable[_Union[ThirdPartyVerifierKey, _Mapping]]] = ..., threshold_signing_key_id: _Optional[int] = ..., threshold_signature: _Optional[bytes] = ...) -> None: ...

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
    __slots__ = ["downgraded_hw_tier", "event_time", "new_public_key", "payload", "peer_id", "prev_event_hash", "quorum_epoch", "revocation_digest", "revocation_expire_time", "revoked_hw_key_hash", "revoked_intermediate_key_id", "roughtime", "seq_no", "signature", "signing_key_id", "transparency_receipt", "type"]
    class Type(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
        __slots__ = []
    BANNED: MeshEvent.Type
    BISCUIT_REVOKED: MeshEvent.Type
    DOWNGRADED_HW_TIER_FIELD_NUMBER: _ClassVar[int]
    EPOCH_CHECKPOINT: MeshEvent.Type
    EVENT_TIME_FIELD_NUMBER: _ClassVar[int]
    HW_KEY_REVOKED: MeshEvent.Type
    HW_TIER_DOWNGRADED: MeshEvent.Type
    INTERMEDIATE_REVOKED: MeshEvent.Type
    KEY_ROTATION: MeshEvent.Type
    NEW_PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    POLICY_UPDATE: MeshEvent.Type
    PREV_EVENT_HASH_FIELD_NUMBER: _ClassVar[int]
    QUARANTINE_COMMIT: MeshEvent.Type
    QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_DIGEST_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    REVOKED_HW_KEY_HASH_FIELD_NUMBER: _ClassVar[int]
    REVOKED_INTERMEDIATE_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    ROUGHTIME_FIELD_NUMBER: _ClassVar[int]
    SEQ_NO_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    SIGNING_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    SUBJECT_REVOKED: MeshEvent.Type
    TRANSPARENCY_RECEIPT_FIELD_NUMBER: _ClassVar[int]
    TYPE_FIELD_NUMBER: _ClassVar[int]
    downgraded_hw_tier: HardwareTier
    event_time: _timestamp_pb2.Timestamp
    new_public_key: bytes
    payload: bytes
    peer_id: str
    prev_event_hash: bytes
    quorum_epoch: int
    revocation_digest: bytes
    revocation_expire_time: _timestamp_pb2.Timestamp
    revoked_hw_key_hash: bytes
    revoked_intermediate_key_id: int
    roughtime: RoughtimeAnchor
    seq_no: int
    signature: bytes
    signing_key_id: int
    transparency_receipt: TransparencyReceipt
    type: MeshEvent.Type
    def __init__(self, type: _Optional[_Union[MeshEvent.Type, str]] = ..., peer_id: _Optional[str] = ..., event_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., new_public_key: _Optional[bytes] = ..., signature: _Optional[bytes] = ..., quorum_epoch: _Optional[int] = ..., signing_key_id: _Optional[int] = ..., seq_no: _Optional[int] = ..., transparency_receipt: _Optional[_Union[TransparencyReceipt, _Mapping]] = ..., payload: _Optional[bytes] = ..., roughtime: _Optional[_Union[RoughtimeAnchor, _Mapping]] = ..., revocation_digest: _Optional[bytes] = ..., revoked_hw_key_hash: _Optional[bytes] = ..., downgraded_hw_tier: _Optional[_Union[HardwareTier, str]] = ..., prev_event_hash: _Optional[bytes] = ..., revocation_expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., revoked_intermediate_key_id: _Optional[int] = ...) -> None: ...

class MobileKeyAttestation(_message.Message):
    __slots__ = ["attestation_blob", "cert_chain_der", "platform", "pop_signature"]
    ATTESTATION_BLOB_FIELD_NUMBER: _ClassVar[int]
    CERT_CHAIN_DER_FIELD_NUMBER: _ClassVar[int]
    PLATFORM_FIELD_NUMBER: _ClassVar[int]
    POP_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    attestation_blob: bytes
    cert_chain_der: _containers.RepeatedScalarFieldContainer[bytes]
    platform: str
    pop_signature: bytes
    def __init__(self, platform: _Optional[str] = ..., cert_chain_der: _Optional[_Iterable[bytes]] = ..., attestation_blob: _Optional[bytes] = ..., pop_signature: _Optional[bytes] = ...) -> None: ...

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

class MultiDomainAttestationProof(_message.Message):
    __slots__ = ["hw_families", "operator_domains", "quorum_epoch", "replica_quote_digests"]
    HW_FAMILIES_FIELD_NUMBER: _ClassVar[int]
    OPERATOR_DOMAINS_FIELD_NUMBER: _ClassVar[int]
    QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    REPLICA_QUOTE_DIGESTS_FIELD_NUMBER: _ClassVar[int]
    hw_families: _containers.RepeatedScalarFieldContainer[str]
    operator_domains: _containers.RepeatedScalarFieldContainer[str]
    quorum_epoch: int
    replica_quote_digests: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, quorum_epoch: _Optional[int] = ..., hw_families: _Optional[_Iterable[str]] = ..., operator_domains: _Optional[_Iterable[str]] = ..., replica_quote_digests: _Optional[_Iterable[bytes]] = ...) -> None: ...

class NitroEvidence(_message.Message):
    __slots__ = ["cose_sign1_doc"]
    COSE_SIGN1_DOC_FIELD_NUMBER: _ClassVar[int]
    cose_sign1_doc: bytes
    def __init__(self, cose_sign1_doc: _Optional[bytes] = ...) -> None: ...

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

class OpenDICEEvidence(_message.Message):
    __slots__ = ["bcc_cbor"]
    BCC_CBOR_FIELD_NUMBER: _ClassVar[int]
    bcc_cbor: bytes
    def __init__(self, bcc_cbor: _Optional[bytes] = ...) -> None: ...

class PIVEvidence(_message.Message):
    __slots__ = ["cert_chain_der", "per_device_unique_cert", "pop_signature"]
    CERT_CHAIN_DER_FIELD_NUMBER: _ClassVar[int]
    PER_DEVICE_UNIQUE_CERT_FIELD_NUMBER: _ClassVar[int]
    POP_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    cert_chain_der: _containers.RepeatedScalarFieldContainer[bytes]
    per_device_unique_cert: bool
    pop_signature: bytes
    def __init__(self, cert_chain_der: _Optional[_Iterable[bytes]] = ..., pop_signature: _Optional[bytes] = ..., per_device_unique_cert: bool = ...) -> None: ...

class PartitionQuarantineNotice(_message.Message):
    __slots__ = ["base_quorum_epoch", "cosignatures", "notice_time", "sub_epoch", "sub_epoch_salt", "target_hw_key_hash", "target_peer_id"]
    BASE_QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    COSIGNATURES_FIELD_NUMBER: _ClassVar[int]
    NOTICE_TIME_FIELD_NUMBER: _ClassVar[int]
    SUB_EPOCH_FIELD_NUMBER: _ClassVar[int]
    SUB_EPOCH_SALT_FIELD_NUMBER: _ClassVar[int]
    TARGET_HW_KEY_HASH_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    base_quorum_epoch: int
    cosignatures: _containers.RepeatedCompositeFieldContainer[Cosignature]
    notice_time: _timestamp_pb2.Timestamp
    sub_epoch: int
    sub_epoch_salt: bytes
    target_hw_key_hash: bytes
    target_peer_id: str
    def __init__(self, target_peer_id: _Optional[str] = ..., target_hw_key_hash: _Optional[bytes] = ..., base_quorum_epoch: _Optional[int] = ..., sub_epoch: _Optional[int] = ..., notice_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., cosignatures: _Optional[_Iterable[_Union[Cosignature, _Mapping]]] = ..., sub_epoch_salt: _Optional[bytes] = ...) -> None: ...

class PartitionSubEpochCert(_message.Message):
    __slots__ = ["base_quorum_epoch", "cosignatures", "expire_time", "leader_peer_id", "partition_start_time", "sub_epoch", "sub_epoch_salt", "vrf_output", "vrf_proof"]
    BASE_QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    COSIGNATURES_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    LEADER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    PARTITION_START_TIME_FIELD_NUMBER: _ClassVar[int]
    SUB_EPOCH_FIELD_NUMBER: _ClassVar[int]
    SUB_EPOCH_SALT_FIELD_NUMBER: _ClassVar[int]
    VRF_OUTPUT_FIELD_NUMBER: _ClassVar[int]
    VRF_PROOF_FIELD_NUMBER: _ClassVar[int]
    base_quorum_epoch: int
    cosignatures: _containers.RepeatedCompositeFieldContainer[Cosignature]
    expire_time: _timestamp_pb2.Timestamp
    leader_peer_id: str
    partition_start_time: _timestamp_pb2.Timestamp
    sub_epoch: int
    sub_epoch_salt: bytes
    vrf_output: bytes
    vrf_proof: bytes
    def __init__(self, base_quorum_epoch: _Optional[int] = ..., sub_epoch: _Optional[int] = ..., sub_epoch_salt: _Optional[bytes] = ..., vrf_output: _Optional[bytes] = ..., vrf_proof: _Optional[bytes] = ..., leader_peer_id: _Optional[str] = ..., partition_start_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., cosignatures: _Optional[_Iterable[_Union[Cosignature, _Mapping]]] = ...) -> None: ...

class PeerEvidenceResponse(_message.Message):
    __slots__ = ["biscuit", "challenge_nonce", "check_time", "expire_time", "fresh_quote", "hw_cap_mask", "hw_family", "hw_key_hash", "hw_tier", "labels", "live_taint_quote", "peer_id", "revocation_ids", "roles", "tuple_digest", "verifying_key"]
    class LabelsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_NONCE_FIELD_NUMBER: _ClassVar[int]
    CHECK_TIME_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    FRESH_QUOTE_FIELD_NUMBER: _ClassVar[int]
    HW_CAP_MASK_FIELD_NUMBER: _ClassVar[int]
    HW_FAMILY_FIELD_NUMBER: _ClassVar[int]
    HW_KEY_HASH_FIELD_NUMBER: _ClassVar[int]
    HW_TIER_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    LIVE_TAINT_QUOTE_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_IDS_FIELD_NUMBER: _ClassVar[int]
    ROLES_FIELD_NUMBER: _ClassVar[int]
    TUPLE_DIGEST_FIELD_NUMBER: _ClassVar[int]
    VERIFYING_KEY_FIELD_NUMBER: _ClassVar[int]
    biscuit: bytes
    challenge_nonce: bytes
    check_time: _timestamp_pb2.Timestamp
    expire_time: _timestamp_pb2.Timestamp
    fresh_quote: HardwareEvidence
    hw_cap_mask: int
    hw_family: str
    hw_key_hash: bytes
    hw_tier: HardwareTier
    labels: _containers.ScalarMap[str, str]
    live_taint_quote: bytes
    peer_id: str
    revocation_ids: _containers.RepeatedScalarFieldContainer[str]
    roles: _containers.RepeatedScalarFieldContainer[str]
    tuple_digest: bytes
    verifying_key: bytes
    def __init__(self, peer_id: _Optional[str] = ..., biscuit: _Optional[bytes] = ..., verifying_key: _Optional[bytes] = ..., roles: _Optional[_Iterable[str]] = ..., labels: _Optional[_Mapping[str, str]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., revocation_ids: _Optional[_Iterable[str]] = ..., check_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., hw_tier: _Optional[_Union[HardwareTier, str]] = ..., hw_family: _Optional[str] = ..., hw_key_hash: _Optional[bytes] = ..., tuple_digest: _Optional[bytes] = ..., hw_cap_mask: _Optional[int] = ..., fresh_quote: _Optional[_Union[HardwareEvidence, _Mapping]] = ..., challenge_nonce: _Optional[bytes] = ..., live_taint_quote: _Optional[bytes] = ...) -> None: ...

class PeerRecord(_message.Message):
    __slots__ = ["addrs", "documents", "ingress", "peer_id", "signed_record"]
    ADDRS_FIELD_NUMBER: _ClassVar[int]
    DOCUMENTS_FIELD_NUMBER: _ClassVar[int]
    INGRESS_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SIGNED_RECORD_FIELD_NUMBER: _ClassVar[int]
    addrs: _containers.RepeatedScalarFieldContainer[str]
    documents: SignedIngressDocuments
    ingress: ServiceIngress
    peer_id: str
    signed_record: SignedProviderRecord
    def __init__(self, peer_id: _Optional[str] = ..., addrs: _Optional[_Iterable[str]] = ..., ingress: _Optional[_Union[ServiceIngress, _Mapping]] = ..., documents: _Optional[_Union[SignedIngressDocuments, _Mapping]] = ..., signed_record: _Optional[_Union[SignedProviderRecord, _Mapping]] = ...) -> None: ...

class PeerTierDowngrade(_message.Message):
    __slots__ = ["downgraded_hw_tier", "peer_id"]
    DOWNGRADED_HW_TIER_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    downgraded_hw_tier: HardwareTier
    peer_id: str
    def __init__(self, peer_id: _Optional[str] = ..., downgraded_hw_tier: _Optional[_Union[HardwareTier, str]] = ...) -> None: ...

class PlatformIdentity(_message.Message):
    __slots__ = ["scopes"]
    SCOPES_FIELD_NUMBER: _ClassVar[int]
    scopes: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, scopes: _Optional[_Iterable[str]] = ...) -> None: ...

class PolicyBinding(_message.Message):
    __slots__ = ["allowed_hw_families", "allowed_tuple_digests", "claims", "members", "min_hw_tier", "required_hw_caps", "role"]
    class ClaimsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ALLOWED_HW_FAMILIES_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_TUPLE_DIGESTS_FIELD_NUMBER: _ClassVar[int]
    CLAIMS_FIELD_NUMBER: _ClassVar[int]
    MEMBERS_FIELD_NUMBER: _ClassVar[int]
    MIN_HW_TIER_FIELD_NUMBER: _ClassVar[int]
    REQUIRED_HW_CAPS_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    allowed_hw_families: _containers.RepeatedScalarFieldContainer[str]
    allowed_tuple_digests: _containers.RepeatedScalarFieldContainer[bytes]
    claims: _containers.ScalarMap[str, str]
    members: _containers.RepeatedScalarFieldContainer[str]
    min_hw_tier: HardwareTier
    required_hw_caps: int
    role: str
    def __init__(self, role: _Optional[str] = ..., members: _Optional[_Iterable[str]] = ..., claims: _Optional[_Mapping[str, str]] = ..., min_hw_tier: _Optional[_Union[HardwareTier, str]] = ..., allowed_hw_families: _Optional[_Iterable[str]] = ..., allowed_tuple_digests: _Optional[_Iterable[bytes]] = ..., required_hw_caps: _Optional[int] = ...) -> None: ...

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
    __slots__ = ["datalog_rules", "gateway_policy", "policy_digest", "policy_epoch", "sign_time", "signature", "signing_key_id", "transparency_receipt"]
    DATALOG_RULES_FIELD_NUMBER: _ClassVar[int]
    GATEWAY_POLICY_FIELD_NUMBER: _ClassVar[int]
    POLICY_DIGEST_FIELD_NUMBER: _ClassVar[int]
    POLICY_EPOCH_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    SIGNING_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    SIGN_TIME_FIELD_NUMBER: _ClassVar[int]
    TRANSPARENCY_RECEIPT_FIELD_NUMBER: _ClassVar[int]
    datalog_rules: _containers.RepeatedScalarFieldContainer[str]
    gateway_policy: GatewayPolicy
    policy_digest: bytes
    policy_epoch: int
    sign_time: _timestamp_pb2.Timestamp
    signature: bytes
    signing_key_id: int
    transparency_receipt: TransparencyReceipt
    def __init__(self, datalog_rules: _Optional[_Iterable[str]] = ..., gateway_policy: _Optional[_Union[GatewayPolicy, _Mapping]] = ..., policy_epoch: _Optional[int] = ..., policy_digest: _Optional[bytes] = ..., signing_key_id: _Optional[int] = ..., signature: _Optional[bytes] = ..., transparency_receipt: _Optional[_Union[TransparencyReceipt, _Mapping]] = ..., sign_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class PolicyConfigUpdateResponse(_message.Message):
    __slots__ = ["error", "success"]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    error: str
    success: bool
    def __init__(self, success: bool = ..., error: _Optional[str] = ...) -> None: ...

class PolicyRole(_message.Message):
    __slots__ = ["allow_ingress_documents", "allowed_declassifier_key_hashes", "allowed_ingress", "allowed_labels", "allowed_publish", "allowed_services", "allowed_targets", "custom_datalog", "http", "min_actor_hw_tier", "min_hw_tier", "name", "partition_reseed_allowed", "require_fresh_check_ttl", "require_hw_pop_on_https", "required_actor_hw_caps", "required_hw_caps"]
    ALLOWED_DECLASSIFIER_KEY_HASHES_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_INGRESS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_LABELS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_PUBLISH_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_SERVICES_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_TARGETS_FIELD_NUMBER: _ClassVar[int]
    ALLOW_INGRESS_DOCUMENTS_FIELD_NUMBER: _ClassVar[int]
    CUSTOM_DATALOG_FIELD_NUMBER: _ClassVar[int]
    HTTP_FIELD_NUMBER: _ClassVar[int]
    MIN_ACTOR_HW_TIER_FIELD_NUMBER: _ClassVar[int]
    MIN_HW_TIER_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    PARTITION_RESEED_ALLOWED_FIELD_NUMBER: _ClassVar[int]
    REQUIRED_ACTOR_HW_CAPS_FIELD_NUMBER: _ClassVar[int]
    REQUIRED_HW_CAPS_FIELD_NUMBER: _ClassVar[int]
    REQUIRE_FRESH_CHECK_TTL_FIELD_NUMBER: _ClassVar[int]
    REQUIRE_HW_POP_ON_HTTPS_FIELD_NUMBER: _ClassVar[int]
    allow_ingress_documents: bool
    allowed_declassifier_key_hashes: _containers.RepeatedScalarFieldContainer[bytes]
    allowed_ingress: _containers.RepeatedCompositeFieldContainer[IngressGrant]
    allowed_labels: _containers.RepeatedScalarFieldContainer[str]
    allowed_publish: _containers.RepeatedScalarFieldContainer[str]
    allowed_services: _containers.RepeatedScalarFieldContainer[str]
    allowed_targets: _containers.RepeatedScalarFieldContainer[str]
    custom_datalog: _containers.RepeatedScalarFieldContainer[str]
    http: _containers.RepeatedCompositeFieldContainer[HTTPGrant]
    min_actor_hw_tier: HardwareTier
    min_hw_tier: HardwareTier
    name: str
    partition_reseed_allowed: bool
    require_fresh_check_ttl: _duration_pb2.Duration
    require_hw_pop_on_https: bool
    required_actor_hw_caps: int
    required_hw_caps: int
    def __init__(self, name: _Optional[str] = ..., allowed_targets: _Optional[_Iterable[str]] = ..., allowed_services: _Optional[_Iterable[str]] = ..., custom_datalog: _Optional[_Iterable[str]] = ..., allowed_labels: _Optional[_Iterable[str]] = ..., http: _Optional[_Iterable[_Union[HTTPGrant, _Mapping]]] = ..., allowed_publish: _Optional[_Iterable[str]] = ..., allowed_ingress: _Optional[_Iterable[_Union[IngressGrant, _Mapping]]] = ..., allow_ingress_documents: bool = ..., min_hw_tier: _Optional[_Union[HardwareTier, str]] = ..., min_actor_hw_tier: _Optional[_Union[HardwareTier, str]] = ..., require_hw_pop_on_https: bool = ..., require_fresh_check_ttl: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., required_hw_caps: _Optional[int] = ..., required_actor_hw_caps: _Optional[int] = ..., allowed_declassifier_key_hashes: _Optional[_Iterable[bytes]] = ..., partition_reseed_allowed: bool = ...) -> None: ...

class RegisterServiceRequest(_message.Message):
    __slots__ = ["command", "service", "target_url"]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    SERVICE_FIELD_NUMBER: _ClassVar[int]
    TARGET_URL_FIELD_NUMBER: _ClassVar[int]
    command: CommandBackend
    service: ServiceInfo
    target_url: str
    def __init__(self, service: _Optional[_Union[ServiceInfo, _Mapping]] = ..., target_url: _Optional[str] = ..., command: _Optional[_Union[CommandBackend, _Mapping]] = ...) -> None: ...

class RestoreReseedRequest(_message.Message):
    __slots__ = ["clone_nonce_hw", "entropy_epoch", "hardware_evidence", "old_peer_id", "vmgenid"]
    CLONE_NONCE_HW_FIELD_NUMBER: _ClassVar[int]
    ENTROPY_EPOCH_FIELD_NUMBER: _ClassVar[int]
    HARDWARE_EVIDENCE_FIELD_NUMBER: _ClassVar[int]
    OLD_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    VMGENID_FIELD_NUMBER: _ClassVar[int]
    clone_nonce_hw: bytes
    entropy_epoch: int
    hardware_evidence: HardwareEvidence
    old_peer_id: str
    vmgenid: bytes
    def __init__(self, clone_nonce_hw: _Optional[bytes] = ..., vmgenid: _Optional[bytes] = ..., old_peer_id: _Optional[str] = ..., entropy_epoch: _Optional[int] = ..., hardware_evidence: _Optional[_Union[HardwareEvidence, _Mapping]] = ...) -> None: ...

class RestoreReseedResponse(_message.Message):
    __slots__ = ["clone_detected", "fresh_biscuit", "quorum_entropy", "quorum_min_epoch", "quorum_signature", "roughtime", "signing_key_id"]
    CLONE_DETECTED_FIELD_NUMBER: _ClassVar[int]
    FRESH_BISCUIT_FIELD_NUMBER: _ClassVar[int]
    QUORUM_ENTROPY_FIELD_NUMBER: _ClassVar[int]
    QUORUM_MIN_EPOCH_FIELD_NUMBER: _ClassVar[int]
    QUORUM_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    ROUGHTIME_FIELD_NUMBER: _ClassVar[int]
    SIGNING_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    clone_detected: bool
    fresh_biscuit: bytes
    quorum_entropy: bytes
    quorum_min_epoch: int
    quorum_signature: bytes
    roughtime: RoughtimeAnchor
    signing_key_id: int
    def __init__(self, quorum_entropy: _Optional[bytes] = ..., quorum_min_epoch: _Optional[int] = ..., clone_detected: bool = ..., fresh_biscuit: _Optional[bytes] = ..., roughtime: _Optional[_Union[RoughtimeAnchor, _Mapping]] = ..., signing_key_id: _Optional[int] = ..., quorum_signature: _Optional[bytes] = ...) -> None: ...

class RevocationsResponse(_message.Message):
    __slots__ = ["banned_peer_ids", "downgraded_peer_tiers", "quorum_epoch", "revocation_head_hash", "revocation_head_seq", "revocation_ids", "revoked_hw_key_hashes", "revoked_intermediate_key_ids", "revoked_subject_digests", "sign_time", "signature", "signing_key_id"]
    BANNED_PEER_IDS_FIELD_NUMBER: _ClassVar[int]
    DOWNGRADED_PEER_TIERS_FIELD_NUMBER: _ClassVar[int]
    QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_HEAD_HASH_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_HEAD_SEQ_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_IDS_FIELD_NUMBER: _ClassVar[int]
    REVOKED_HW_KEY_HASHES_FIELD_NUMBER: _ClassVar[int]
    REVOKED_INTERMEDIATE_KEY_IDS_FIELD_NUMBER: _ClassVar[int]
    REVOKED_SUBJECT_DIGESTS_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    SIGNING_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    SIGN_TIME_FIELD_NUMBER: _ClassVar[int]
    banned_peer_ids: _containers.RepeatedScalarFieldContainer[str]
    downgraded_peer_tiers: _containers.RepeatedCompositeFieldContainer[PeerTierDowngrade]
    quorum_epoch: int
    revocation_head_hash: bytes
    revocation_head_seq: int
    revocation_ids: _containers.RepeatedScalarFieldContainer[str]
    revoked_hw_key_hashes: _containers.RepeatedScalarFieldContainer[bytes]
    revoked_intermediate_key_ids: _containers.RepeatedScalarFieldContainer[int]
    revoked_subject_digests: _containers.RepeatedScalarFieldContainer[bytes]
    sign_time: _timestamp_pb2.Timestamp
    signature: bytes
    signing_key_id: int
    def __init__(self, revocation_ids: _Optional[_Iterable[str]] = ..., banned_peer_ids: _Optional[_Iterable[str]] = ..., revoked_hw_key_hashes: _Optional[_Iterable[bytes]] = ..., revoked_subject_digests: _Optional[_Iterable[bytes]] = ..., revoked_intermediate_key_ids: _Optional[_Iterable[int]] = ..., downgraded_peer_tiers: _Optional[_Iterable[_Union[PeerTierDowngrade, _Mapping]]] = ..., quorum_epoch: _Optional[int] = ..., revocation_head_seq: _Optional[int] = ..., revocation_head_hash: _Optional[bytes] = ..., signing_key_id: _Optional[int] = ..., signature: _Optional[bytes] = ..., sign_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class RootKeyEntry(_message.Message):
    __slots__ = ["algorithm", "expire_time", "not_before_time", "public_key", "root_key_id"]
    ALGORITHM_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    NOT_BEFORE_TIME_FIELD_NUMBER: _ClassVar[int]
    PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    ROOT_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    algorithm: str
    expire_time: _timestamp_pb2.Timestamp
    not_before_time: _timestamp_pb2.Timestamp
    public_key: bytes
    root_key_id: int
    def __init__(self, root_key_id: _Optional[int] = ..., algorithm: _Optional[str] = ..., public_key: _Optional[bytes] = ..., not_before_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class RoughtimeAnchor(_message.Message):
    __slots__ = ["midpoint_time", "radius", "signed_response"]
    MIDPOINT_TIME_FIELD_NUMBER: _ClassVar[int]
    RADIUS_FIELD_NUMBER: _ClassVar[int]
    SIGNED_RESPONSE_FIELD_NUMBER: _ClassVar[int]
    midpoint_time: _timestamp_pb2.Timestamp
    radius: _duration_pb2.Duration
    signed_response: bytes
    def __init__(self, midpoint_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., radius: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., signed_response: _Optional[bytes] = ...) -> None: ...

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
    __slots__ = ["addresses", "connection_limit", "connections", "hw_cap_mask", "hw_family", "hw_key_hash", "hw_tier", "ingress_url", "labels", "operator_domain", "peer_id", "stratum", "vrf_public_key_p256"]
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
    HW_CAP_MASK_FIELD_NUMBER: _ClassVar[int]
    HW_FAMILY_FIELD_NUMBER: _ClassVar[int]
    HW_KEY_HASH_FIELD_NUMBER: _ClassVar[int]
    HW_TIER_FIELD_NUMBER: _ClassVar[int]
    INGRESS_URL_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    OPERATOR_DOMAIN_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    STRATUM_FIELD_NUMBER: _ClassVar[int]
    VRF_PUBLIC_KEY_P256_FIELD_NUMBER: _ClassVar[int]
    addresses: _containers.RepeatedScalarFieldContainer[str]
    connection_limit: int
    connections: int
    hw_cap_mask: int
    hw_family: str
    hw_key_hash: bytes
    hw_tier: HardwareTier
    ingress_url: str
    labels: _containers.ScalarMap[str, str]
    operator_domain: str
    peer_id: str
    stratum: NetworkStratum
    vrf_public_key_p256: bytes
    def __init__(self, peer_id: _Optional[str] = ..., addresses: _Optional[_Iterable[str]] = ..., labels: _Optional[_Mapping[str, str]] = ..., connections: _Optional[int] = ..., connection_limit: _Optional[int] = ..., ingress_url: _Optional[str] = ..., hw_tier: _Optional[_Union[HardwareTier, str]] = ..., hw_family: _Optional[str] = ..., stratum: _Optional[_Union[NetworkStratum, str]] = ..., hw_key_hash: _Optional[bytes] = ..., operator_domain: _Optional[str] = ..., vrf_public_key_p256: _Optional[bytes] = ..., hw_cap_mask: _Optional[int] = ...) -> None: ...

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
    __slots__ = ["addresses", "biscuit", "challenge_signature", "challenge_unix_ms", "connected_peers", "connection_limit", "connections", "dht_size", "fresh_quote", "ingress_url", "peer_id", "redact_peer_graph", "requested_stratum", "ttl"]
    ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    CONNECTED_PEERS_FIELD_NUMBER: _ClassVar[int]
    CONNECTIONS_FIELD_NUMBER: _ClassVar[int]
    CONNECTION_LIMIT_FIELD_NUMBER: _ClassVar[int]
    DHT_SIZE_FIELD_NUMBER: _ClassVar[int]
    FRESH_QUOTE_FIELD_NUMBER: _ClassVar[int]
    INGRESS_URL_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    REDACT_PEER_GRAPH_FIELD_NUMBER: _ClassVar[int]
    REQUESTED_STRATUM_FIELD_NUMBER: _ClassVar[int]
    TTL_FIELD_NUMBER: _ClassVar[int]
    addresses: _containers.RepeatedScalarFieldContainer[str]
    biscuit: bytes
    challenge_signature: bytes
    challenge_unix_ms: int
    connected_peers: _containers.RepeatedScalarFieldContainer[str]
    connection_limit: int
    connections: int
    dht_size: int
    fresh_quote: HardwareEvidence
    ingress_url: str
    peer_id: str
    redact_peer_graph: bool
    requested_stratum: NetworkStratum
    ttl: _duration_pb2.Duration
    def __init__(self, peer_id: _Optional[str] = ..., addresses: _Optional[_Iterable[str]] = ..., biscuit: _Optional[bytes] = ..., connected_peers: _Optional[_Iterable[str]] = ..., dht_size: _Optional[int] = ..., challenge_unix_ms: _Optional[int] = ..., challenge_signature: _Optional[bytes] = ..., ttl: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., connections: _Optional[int] = ..., connection_limit: _Optional[int] = ..., ingress_url: _Optional[str] = ..., redact_peer_graph: bool = ..., requested_stratum: _Optional[_Union[NetworkStratum, str]] = ..., fresh_quote: _Optional[_Union[HardwareEvidence, _Mapping]] = ...) -> None: ...

class RouterLeaseResponse(_message.Message):
    __slots__ = ["error", "expire_time", "success"]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    error: str
    expire_time: _timestamp_pb2.Timestamp
    success: bool
    def __init__(self, success: bool = ..., error: _Optional[str] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class SEVSNPEvidence(_message.Message):
    __slots__ = ["attestation_report", "vcek_cert_chain", "vmpl"]
    ATTESTATION_REPORT_FIELD_NUMBER: _ClassVar[int]
    VCEK_CERT_CHAIN_FIELD_NUMBER: _ClassVar[int]
    VMPL_FIELD_NUMBER: _ClassVar[int]
    attestation_report: bytes
    vcek_cert_chain: _containers.RepeatedScalarFieldContainer[bytes]
    vmpl: int
    def __init__(self, attestation_report: _Optional[bytes] = ..., vcek_cert_chain: _Optional[_Iterable[bytes]] = ..., vmpl: _Optional[int] = ...) -> None: ...

class STSTokenRequest(_message.Message):
    __slots__ = ["audience", "biscuit", "challenge_signature", "challenge_unix_ms", "destination", "live_taint_quote", "payload_sha256"]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    BISCUIT_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    DESTINATION_FIELD_NUMBER: _ClassVar[int]
    LIVE_TAINT_QUOTE_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_SHA256_FIELD_NUMBER: _ClassVar[int]
    audience: str
    biscuit: bytes
    challenge_signature: bytes
    challenge_unix_ms: int
    destination: str
    live_taint_quote: bytes
    payload_sha256: bytes
    def __init__(self, biscuit: _Optional[bytes] = ..., destination: _Optional[str] = ..., audience: _Optional[str] = ..., challenge_unix_ms: _Optional[int] = ..., challenge_signature: _Optional[bytes] = ..., payload_sha256: _Optional[bytes] = ..., live_taint_quote: _Optional[bytes] = ...) -> None: ...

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
    __slots__ = ["description", "flow_roles", "ingress", "min_caller_hw_tier", "name", "required_caller_hw_caps", "taint_labels", "tool_manifest_sha256", "type"]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    FLOW_ROLES_FIELD_NUMBER: _ClassVar[int]
    INGRESS_FIELD_NUMBER: _ClassVar[int]
    MIN_CALLER_HW_TIER_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    REQUIRED_CALLER_HW_CAPS_FIELD_NUMBER: _ClassVar[int]
    TAINT_LABELS_FIELD_NUMBER: _ClassVar[int]
    TOOL_MANIFEST_SHA256_FIELD_NUMBER: _ClassVar[int]
    TYPE_FIELD_NUMBER: _ClassVar[int]
    description: str
    flow_roles: _containers.RepeatedScalarFieldContainer[FlowRole]
    ingress: ServiceIngress
    min_caller_hw_tier: HardwareTier
    name: str
    required_caller_hw_caps: int
    taint_labels: _containers.RepeatedScalarFieldContainer[str]
    tool_manifest_sha256: bytes
    type: ServiceType
    def __init__(self, type: _Optional[_Union[ServiceType, str]] = ..., name: _Optional[str] = ..., description: _Optional[str] = ..., ingress: _Optional[_Union[ServiceIngress, _Mapping]] = ..., flow_roles: _Optional[_Iterable[_Union[FlowRole, str]]] = ..., tool_manifest_sha256: _Optional[bytes] = ..., taint_labels: _Optional[_Iterable[str]] = ..., min_caller_hw_tier: _Optional[_Union[HardwareTier, str]] = ..., required_caller_hw_caps: _Optional[int] = ...) -> None: ...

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

class SignedDirectoryAnswer(_message.Message):
    __slots__ = ["answer_time", "caller_nonce", "epoch", "key", "record_set_digest", "revocation_head_hash", "revocation_head_seq", "router_peer_id", "signature"]
    ANSWER_TIME_FIELD_NUMBER: _ClassVar[int]
    CALLER_NONCE_FIELD_NUMBER: _ClassVar[int]
    EPOCH_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    RECORD_SET_DIGEST_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_HEAD_HASH_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_HEAD_SEQ_FIELD_NUMBER: _ClassVar[int]
    ROUTER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    answer_time: _timestamp_pb2.Timestamp
    caller_nonce: bytes
    epoch: int
    key: bytes
    record_set_digest: bytes
    revocation_head_hash: bytes
    revocation_head_seq: int
    router_peer_id: str
    signature: bytes
    def __init__(self, router_peer_id: _Optional[str] = ..., key: _Optional[bytes] = ..., caller_nonce: _Optional[bytes] = ..., epoch: _Optional[int] = ..., record_set_digest: _Optional[bytes] = ..., revocation_head_seq: _Optional[int] = ..., revocation_head_hash: _Optional[bytes] = ..., answer_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., signature: _Optional[bytes] = ...) -> None: ...

class SignedIngressDocuments(_message.Message):
    __slots__ = ["payload", "peer_signature"]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    PEER_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    payload: bytes
    peer_signature: bytes
    def __init__(self, payload: _Optional[bytes] = ..., peer_signature: _Optional[bytes] = ...) -> None: ...

class SignedProviderRecord(_message.Message):
    __slots__ = ["addrs", "epoch", "expire_time", "ingress", "key", "provider_biscuit", "provider_peer_id", "seq_no", "service", "signature"]
    ADDRS_FIELD_NUMBER: _ClassVar[int]
    EPOCH_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    INGRESS_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_BISCUIT_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SEQ_NO_FIELD_NUMBER: _ClassVar[int]
    SERVICE_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    addrs: _containers.RepeatedScalarFieldContainer[str]
    epoch: int
    expire_time: _timestamp_pb2.Timestamp
    ingress: ServiceIngress
    key: bytes
    provider_biscuit: bytes
    provider_peer_id: str
    seq_no: int
    service: str
    signature: bytes
    def __init__(self, key: _Optional[bytes] = ..., provider_peer_id: _Optional[str] = ..., service: _Optional[str] = ..., addrs: _Optional[_Iterable[str]] = ..., ingress: _Optional[_Union[ServiceIngress, _Mapping]] = ..., provider_biscuit: _Optional[bytes] = ..., seq_no: _Optional[int] = ..., epoch: _Optional[int] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., signature: _Optional[bytes] = ...) -> None: ...

class SignedWithdrawal(_message.Message):
    __slots__ = ["epoch", "key", "provider_peer_id", "seq_no", "signature", "withdraw_time"]
    EPOCH_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SEQ_NO_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    WITHDRAW_TIME_FIELD_NUMBER: _ClassVar[int]
    epoch: int
    key: bytes
    provider_peer_id: str
    seq_no: int
    signature: bytes
    withdraw_time: _timestamp_pb2.Timestamp
    def __init__(self, key: _Optional[bytes] = ..., provider_peer_id: _Optional[str] = ..., seq_no: _Optional[int] = ..., epoch: _Optional[int] = ..., withdraw_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., signature: _Optional[bytes] = ...) -> None: ...

class SuppressionEvidence(_message.Message):
    __slots__ = ["accused_router_peer_id", "answer_a", "answer_b", "kind", "placement_receipt", "prior_watermark", "reporter_signature"]
    class Kind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
        __slots__ = []
    ACCUSED_ROUTER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    ANSWER_A_FIELD_NUMBER: _ClassVar[int]
    ANSWER_B_FIELD_NUMBER: _ClassVar[int]
    EQUIVOCATION: SuppressionEvidence.Kind
    KIND_FIELD_NUMBER: _ClassVar[int]
    KIND_UNSPECIFIED: SuppressionEvidence.Kind
    PLACEMENT_RECEIPT_FIELD_NUMBER: _ClassVar[int]
    PRIOR_WATERMARK_FIELD_NUMBER: _ClassVar[int]
    RECORD_OMISSION: SuppressionEvidence.Kind
    REPORTER_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_SUPPRESSION: SuppressionEvidence.Kind
    accused_router_peer_id: str
    answer_a: SignedDirectoryAnswer
    answer_b: SignedDirectoryAnswer
    kind: SuppressionEvidence.Kind
    placement_receipt: DirectoryPlacementReceipt
    prior_watermark: EventWatermarkReceipt
    reporter_signature: bytes
    def __init__(self, kind: _Optional[_Union[SuppressionEvidence.Kind, str]] = ..., accused_router_peer_id: _Optional[str] = ..., placement_receipt: _Optional[_Union[DirectoryPlacementReceipt, _Mapping]] = ..., answer_a: _Optional[_Union[SignedDirectoryAnswer, _Mapping]] = ..., answer_b: _Optional[_Union[SignedDirectoryAnswer, _Mapping]] = ..., prior_watermark: _Optional[_Union[EventWatermarkReceipt, _Mapping]] = ..., reporter_signature: _Optional[bytes] = ...) -> None: ...

class TDXEvidence(_message.Message):
    __slots__ = ["collateral_json", "quote", "split_l1_mode"]
    COLLATERAL_JSON_FIELD_NUMBER: _ClassVar[int]
    QUOTE_FIELD_NUMBER: _ClassVar[int]
    SPLIT_L1_MODE_FIELD_NUMBER: _ClassVar[int]
    collateral_json: bytes
    quote: bytes
    split_l1_mode: bool
    def __init__(self, quote: _Optional[bytes] = ..., collateral_json: _Optional[bytes] = ..., split_l1_mode: bool = ...) -> None: ...

class TPM2Evidence(_message.Message):
    __slots__ = ["ak_pub", "ek_cert_chain", "pcrs_cbor", "quote_attest", "quote_signature"]
    AK_PUB_FIELD_NUMBER: _ClassVar[int]
    EK_CERT_CHAIN_FIELD_NUMBER: _ClassVar[int]
    PCRS_CBOR_FIELD_NUMBER: _ClassVar[int]
    QUOTE_ATTEST_FIELD_NUMBER: _ClassVar[int]
    QUOTE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    ak_pub: bytes
    ek_cert_chain: _containers.RepeatedScalarFieldContainer[bytes]
    pcrs_cbor: bytes
    quote_attest: bytes
    quote_signature: bytes
    def __init__(self, ak_pub: _Optional[bytes] = ..., quote_attest: _Optional[bytes] = ..., quote_signature: _Optional[bytes] = ..., ek_cert_chain: _Optional[_Iterable[bytes]] = ..., pcrs_cbor: _Optional[bytes] = ...) -> None: ...

class TaskAuthorizationRule(_message.Message):
    __slots__ = ["denied_roles", "display_name", "expire_time", "name", "pinned_tool_manifests", "rules", "taint_domain_id", "taint_labels"]
    class PinnedToolManifestsEntry(_message.Message):
        __slots__ = ["key", "value"]
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: bytes
        def __init__(self, key: _Optional[str] = ..., value: _Optional[bytes] = ...) -> None: ...
    DENIED_ROLES_FIELD_NUMBER: _ClassVar[int]
    DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    PINNED_TOOL_MANIFESTS_FIELD_NUMBER: _ClassVar[int]
    RULES_FIELD_NUMBER: _ClassVar[int]
    TAINT_DOMAIN_ID_FIELD_NUMBER: _ClassVar[int]
    TAINT_LABELS_FIELD_NUMBER: _ClassVar[int]
    denied_roles: _containers.RepeatedScalarFieldContainer[FlowRole]
    display_name: str
    expire_time: _timestamp_pb2.Timestamp
    name: str
    pinned_tool_manifests: _containers.ScalarMap[str, bytes]
    rules: _containers.RepeatedCompositeFieldContainer[TaskRule]
    taint_domain_id: int
    taint_labels: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, name: _Optional[str] = ..., display_name: _Optional[str] = ..., rules: _Optional[_Iterable[_Union[TaskRule, _Mapping]]] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., taint_labels: _Optional[_Iterable[str]] = ..., denied_roles: _Optional[_Iterable[_Union[FlowRole, str]]] = ..., pinned_tool_manifests: _Optional[_Mapping[str, bytes]] = ..., taint_domain_id: _Optional[int] = ...) -> None: ...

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

class ThirdPartyVerifierKey(_message.Message):
    __slots__ = ["algorithm", "approver_hw_tier", "expire_time", "hw_family", "key_id", "not_before_time", "operator_domain", "public_key", "purpose"]
    ALGORITHM_FIELD_NUMBER: _ClassVar[int]
    APPROVER_HW_TIER_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    HW_FAMILY_FIELD_NUMBER: _ClassVar[int]
    KEY_ID_FIELD_NUMBER: _ClassVar[int]
    NOT_BEFORE_TIME_FIELD_NUMBER: _ClassVar[int]
    OPERATOR_DOMAIN_FIELD_NUMBER: _ClassVar[int]
    PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    PURPOSE_FIELD_NUMBER: _ClassVar[int]
    algorithm: str
    approver_hw_tier: HardwareTier
    expire_time: _timestamp_pb2.Timestamp
    hw_family: str
    key_id: str
    not_before_time: _timestamp_pb2.Timestamp
    operator_domain: str
    public_key: bytes
    purpose: str
    def __init__(self, key_id: _Optional[str] = ..., algorithm: _Optional[str] = ..., public_key: _Optional[bytes] = ..., purpose: _Optional[str] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., hw_family: _Optional[str] = ..., operator_domain: _Optional[str] = ..., approver_hw_tier: _Optional[_Union[HardwareTier, str]] = ..., not_before_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class TokenExchangeRequest(_message.Message):
    __slots__ = ["actor_hardware_evidence", "challenge_signature", "challenge_unix_ms", "seal", "subject_hardware_evidence", "subject_token", "task_rule"]
    ACTOR_HARDWARE_EVIDENCE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    SEAL_FIELD_NUMBER: _ClassVar[int]
    SUBJECT_HARDWARE_EVIDENCE_FIELD_NUMBER: _ClassVar[int]
    SUBJECT_TOKEN_FIELD_NUMBER: _ClassVar[int]
    TASK_RULE_FIELD_NUMBER: _ClassVar[int]
    actor_hardware_evidence: HardwareEvidence
    challenge_signature: bytes
    challenge_unix_ms: int
    seal: bool
    subject_hardware_evidence: HardwareEvidence
    subject_token: str
    task_rule: TaskAuthorizationRule
    def __init__(self, subject_token: _Optional[str] = ..., task_rule: _Optional[_Union[TaskAuthorizationRule, _Mapping]] = ..., seal: bool = ..., challenge_unix_ms: _Optional[int] = ..., challenge_signature: _Optional[bytes] = ..., subject_hardware_evidence: _Optional[_Union[HardwareEvidence, _Mapping]] = ..., actor_hardware_evidence: _Optional[_Union[HardwareEvidence, _Mapping]] = ...) -> None: ...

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
    __slots__ = ["challenge_signature", "challenge_unix_ms", "clone_gen", "hardware_evidence", "jwt", "peer_id", "quorum_min_epoch"]
    CHALLENGE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    CHALLENGE_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    CLONE_GEN_FIELD_NUMBER: _ClassVar[int]
    HARDWARE_EVIDENCE_FIELD_NUMBER: _ClassVar[int]
    JWT_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    QUORUM_MIN_EPOCH_FIELD_NUMBER: _ClassVar[int]
    challenge_signature: bytes
    challenge_unix_ms: int
    clone_gen: bytes
    hardware_evidence: HardwareEvidence
    jwt: str
    peer_id: str
    quorum_min_epoch: int
    def __init__(self, challenge_signature: _Optional[bytes] = ..., challenge_unix_ms: _Optional[int] = ..., peer_id: _Optional[str] = ..., jwt: _Optional[str] = ..., hardware_evidence: _Optional[_Union[HardwareEvidence, _Mapping]] = ..., quorum_min_epoch: _Optional[int] = ..., clone_gen: _Optional[bytes] = ...) -> None: ...

class TokenRefreshResponse(_message.Message):
    __slots__ = ["biscuit_token", "error_message", "expire_time", "quorum_epoch", "roughtime"]
    BISCUIT_TOKEN_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    EXPIRE_TIME_FIELD_NUMBER: _ClassVar[int]
    QUORUM_EPOCH_FIELD_NUMBER: _ClassVar[int]
    ROUGHTIME_FIELD_NUMBER: _ClassVar[int]
    biscuit_token: bytes
    error_message: str
    expire_time: _timestamp_pb2.Timestamp
    quorum_epoch: int
    roughtime: RoughtimeAnchor
    def __init__(self, biscuit_token: _Optional[bytes] = ..., expire_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., error_message: _Optional[str] = ..., quorum_epoch: _Optional[int] = ..., roughtime: _Optional[_Union[RoughtimeAnchor, _Mapping]] = ...) -> None: ...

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

class TransparencyReceipt(_message.Message):
    __slots__ = ["inclusion_proof", "leaf_index", "log_id", "root_hash", "tree_size", "witness_cosignature"]
    INCLUSION_PROOF_FIELD_NUMBER: _ClassVar[int]
    LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    LOG_ID_FIELD_NUMBER: _ClassVar[int]
    ROOT_HASH_FIELD_NUMBER: _ClassVar[int]
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    WITNESS_COSIGNATURE_FIELD_NUMBER: _ClassVar[int]
    inclusion_proof: _containers.RepeatedScalarFieldContainer[bytes]
    leaf_index: int
    log_id: str
    root_hash: bytes
    tree_size: int
    witness_cosignature: bytes
    def __init__(self, log_id: _Optional[str] = ..., tree_size: _Optional[int] = ..., root_hash: _Optional[bytes] = ..., leaf_index: _Optional[int] = ..., inclusion_proof: _Optional[_Iterable[bytes]] = ..., witness_cosignature: _Optional[bytes] = ...) -> None: ...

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

class WebAuthnAdminApproval(_message.Message):
    __slots__ = ["admin_id", "authenticator_data", "client_data_json", "signature"]
    ADMIN_ID_FIELD_NUMBER: _ClassVar[int]
    AUTHENTICATOR_DATA_FIELD_NUMBER: _ClassVar[int]
    CLIENT_DATA_JSON_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    admin_id: str
    authenticator_data: bytes
    client_data_json: bytes
    signature: bytes
    def __init__(self, admin_id: _Optional[str] = ..., authenticator_data: _Optional[bytes] = ..., client_data_json: _Optional[bytes] = ..., signature: _Optional[bytes] = ...) -> None: ...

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

class HardwareTier(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class NetworkStratum(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class FlowRole(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class QuarantineState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class GatewayMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []

class RoutePreference(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = []
