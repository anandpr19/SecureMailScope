"""initial schema

Revision ID: 0001_initial
Revises: 
Create Date: 2026-08-29 23:29:53.917588
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0001_initial'
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table('rule_set_version',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('version', sa.String(length=64), nullable=False),
    sa.Column('effective_date', sa.String(length=32), nullable=False),
    sa.Column('content_hash', sa.String(length=64), nullable=False),
    sa.Column('rule_count', sa.Integer(), nullable=False),
    sa.Column('sources', sa.JSON(), nullable=False),
    sa.Column('loaded_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('content_hash')
    )
    op.create_table('capture',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('original_filename', sa.String(length=512), nullable=False),
    sa.Column('stored_filename', sa.String(length=128), nullable=False),
    sa.Column('sha256', sa.String(length=64), nullable=False),
    sa.Column('size_bytes', sa.BigInteger(), nullable=False),
    sa.Column('link_type', sa.String(length=64), nullable=True),
    sa.Column('file_format', sa.String(length=32), nullable=True),
    sa.Column('packet_count', sa.Integer(), nullable=False),
    sa.Column('truncated', sa.Boolean(), nullable=False),
    sa.Column('capture_started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('capture_ended_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('case_reference', sa.String(length=128), nullable=True),
    sa.Column('notes', sa.Text(), nullable=True),
    sa.Column('posture_score', sa.Float(), nullable=True),
    sa.Column('risk_classification', sa.String(length=32), nullable=True),
    sa.Column('scoring_detail', sa.JSON(), nullable=True),
    sa.Column('anomaly_status', sa.String(length=32), nullable=True),
    sa.Column('anomaly_detail', sa.JSON(), nullable=True),
    sa.Column('analysis_limitations', sa.JSON(), nullable=True),
    sa.Column('rule_set_id', sa.String(length=32), nullable=True),
    sa.Column('feature_schema_version', sa.String(length=32), nullable=True),
    sa.Column('tool_version', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['rule_set_id'], ['rule_set_version.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('stored_filename')
    )
    with op.batch_alter_table('capture', schema=None) as batch_op:
        batch_op.create_index('ix_capture_created_at', ['created_at'], unique=False)
        batch_op.create_index('ix_capture_sha256', ['sha256'], unique=False)

    op.create_table('analysis_job',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('capture_id', sa.String(length=32), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('stage', sa.String(length=64), nullable=True),
    sa.Column('progress', sa.Float(), nullable=False),
    sa.Column('backend', sa.String(length=16), nullable=False),
    sa.Column('external_job_id', sa.String(length=128), nullable=True),
    sa.Column('error_code', sa.String(length=64), nullable=True),
    sa.Column('error_message', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['capture_id'], ['capture.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('analysis_job', schema=None) as batch_op:
        batch_op.create_index('ix_job_status', ['status'], unique=False)

    op.create_table('network_session',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('capture_id', sa.String(length=32), nullable=False),
    sa.Column('flow_key', sa.String(length=160), nullable=False),
    sa.Column('stream_index', sa.Integer(), nullable=False),
    sa.Column('client_ip', sa.String(length=64), nullable=False),
    sa.Column('client_port', sa.Integer(), nullable=False),
    sa.Column('server_ip', sa.String(length=64), nullable=False),
    sa.Column('server_port', sa.Integer(), nullable=False),
    sa.Column('ip_version', sa.Integer(), nullable=False),
    sa.Column('protocol', sa.String(length=16), nullable=False),
    sa.Column('protocol_confidence', sa.Float(), nullable=False),
    sa.Column('protocol_evidence', sa.String(length=32), nullable=True),
    sa.Column('encryption_state', sa.String(length=32), nullable=False),
    sa.Column('starttls_state', sa.String(length=32), nullable=True),
    sa.Column('starttls_offered', sa.Boolean(), nullable=False),
    sa.Column('starttls_requested', sa.Boolean(), nullable=False),
    sa.Column('starttls_accepted', sa.Boolean(), nullable=False),
    sa.Column('cleartext_auth_observed', sa.Boolean(), nullable=False),
    sa.Column('auth_mechanisms', sa.JSON(), nullable=True),
    sa.Column('server_banner', sa.Text(), nullable=True),
    sa.Column('ehlo_capabilities', sa.JSON(), nullable=True),
    sa.Column('packet_count', sa.Integer(), nullable=False),
    sa.Column('first_packet_index', sa.Integer(), nullable=True),
    sa.Column('last_packet_index', sa.Integer(), nullable=True),
    sa.Column('bytes_client_to_server', sa.BigInteger(), nullable=False),
    sa.Column('bytes_server_to_client', sa.BigInteger(), nullable=False),
    sa.Column('retransmission_count', sa.Integer(), nullable=False),
    sa.Column('out_of_order_count', sa.Integer(), nullable=False),
    sa.Column('duplicate_segment_count', sa.Integer(), nullable=False),
    sa.Column('gap_count', sa.Integer(), nullable=False),
    sa.Column('missing_bytes', sa.BigInteger(), nullable=False),
    sa.Column('termination', sa.String(length=16), nullable=True),
    sa.Column('complete_handshake', sa.Boolean(), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('ended_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('duration_seconds', sa.Float(), nullable=True),
    sa.Column('protocol_timeline', sa.JSON(), nullable=True),
    sa.Column('notes', sa.JSON(), nullable=True),
    sa.ForeignKeyConstraint(['capture_id'], ['capture.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('capture_id', 'flow_key', name='uq_session_capture_flow')
    )
    with op.batch_alter_table('network_session', schema=None) as batch_op:
        batch_op.create_index('ix_session_encryption', ['capture_id', 'encryption_state'], unique=False)
        batch_op.create_index('ix_session_protocol', ['capture_id', 'protocol'], unique=False)
        batch_op.create_index('ix_session_server', ['capture_id', 'server_ip', 'server_port'], unique=False)

    op.create_table('report_artifact',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('capture_id', sa.String(length=32), nullable=False),
    sa.Column('format', sa.String(length=8), nullable=False),
    sa.Column('filename', sa.String(length=160), nullable=False),
    sa.Column('size_bytes', sa.BigInteger(), nullable=False),
    sa.Column('sha256', sa.String(length=64), nullable=True),
    sa.Column('generated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['capture_id'], ['capture.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('capture_id', 'format', name='uq_report_capture_format')
    )
    op.create_table('analysis_feature',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('capture_id', sa.String(length=32), nullable=False),
    sa.Column('session_id', sa.String(length=32), nullable=False),
    sa.Column('schema_version', sa.String(length=32), nullable=False),
    sa.Column('features', sa.JSON(), nullable=False),
    sa.Column('anomaly_score', sa.Float(), nullable=True),
    sa.Column('anomaly_label', sa.String(length=32), nullable=True),
    sa.Column('contributions', sa.JSON(), nullable=True),
    sa.ForeignKeyConstraint(['capture_id'], ['capture.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['session_id'], ['network_session.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('session_id')
    )
    with op.batch_alter_table('analysis_feature', schema=None) as batch_op:
        batch_op.create_index('ix_feature_capture', ['capture_id'], unique=False)

    op.create_table('finding',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('capture_id', sa.String(length=32), nullable=False),
    sa.Column('session_id', sa.String(length=32), nullable=True),
    sa.Column('rule_id', sa.String(length=64), nullable=False),
    sa.Column('rule_version', sa.String(length=32), nullable=True),
    sa.Column('title', sa.String(length=255), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('severity_weight', sa.Float(), nullable=False),
    sa.Column('confidence', sa.String(length=16), nullable=False),
    sa.Column('status', sa.String(length=24), nullable=False),
    sa.Column('category', sa.String(length=48), nullable=True),
    sa.Column('evidence', sa.JSON(), nullable=True),
    sa.Column('standards', sa.JSON(), nullable=True),
    sa.Column('remediation', sa.Text(), nullable=True),
    sa.Column('packet_range', sa.JSON(), nullable=True),
    sa.Column('detected_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['capture_id'], ['capture.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['session_id'], ['network_session.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('finding', schema=None) as batch_op:
        batch_op.create_index('ix_finding_capture_severity', ['capture_id', 'severity'], unique=False)
        batch_op.create_index('ix_finding_rule', ['capture_id', 'rule_id'], unique=False)

    op.create_table('tls_handshake',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('session_id', sa.String(length=32), nullable=False),
    sa.Column('client_hello_seen', sa.Boolean(), nullable=False),
    sa.Column('server_hello_seen', sa.Boolean(), nullable=False),
    sa.Column('handshake_complete', sa.Boolean(), nullable=False),
    sa.Column('record_version', sa.String(length=16), nullable=True),
    sa.Column('client_max_version', sa.String(length=16), nullable=True),
    sa.Column('offered_versions', sa.JSON(), nullable=True),
    sa.Column('negotiated_version', sa.String(length=16), nullable=True),
    sa.Column('version_source', sa.String(length=32), nullable=True),
    sa.Column('offered_cipher_suites', sa.JSON(), nullable=True),
    sa.Column('negotiated_cipher_suite', sa.String(length=64), nullable=True),
    sa.Column('negotiated_cipher_id', sa.Integer(), nullable=True),
    sa.Column('key_exchange', sa.String(length=32), nullable=True),
    sa.Column('authentication', sa.String(length=32), nullable=True),
    sa.Column('encryption_algorithm', sa.String(length=32), nullable=True),
    sa.Column('mac_algorithm', sa.String(length=32), nullable=True),
    sa.Column('forward_secrecy', sa.String(length=24), nullable=True),
    sa.Column('supported_groups', sa.JSON(), nullable=True),
    sa.Column('negotiated_group', sa.String(length=32), nullable=True),
    sa.Column('signature_algorithms', sa.JSON(), nullable=True),
    sa.Column('peer_signature_algorithm', sa.String(length=48), nullable=True),
    sa.Column('alpn_offered', sa.JSON(), nullable=True),
    sa.Column('alpn_selected', sa.String(length=32), nullable=True),
    sa.Column('sni', sa.String(length=255), nullable=True),
    sa.Column('session_reuse', sa.String(length=24), nullable=True),
    sa.Column('renegotiation_info', sa.Boolean(), nullable=True),
    sa.Column('compression_methods', sa.JSON(), nullable=True),
    sa.Column('certificate_visibility', sa.String(length=24), nullable=False),
    sa.Column('alerts', sa.JSON(), nullable=True),
    sa.Column('field_availability', sa.JSON(), nullable=True),
    sa.Column('first_packet_index', sa.Integer(), nullable=True),
    sa.Column('last_packet_index', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['session_id'], ['network_session.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('session_id')
    )
    with op.batch_alter_table('tls_handshake', schema=None) as batch_op:
        batch_op.create_index('ix_handshake_version', ['negotiated_version'], unique=False)

    op.create_table('certificate',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('handshake_id', sa.String(length=32), nullable=False),
    sa.Column('chain_position', sa.Integer(), nullable=False),
    sa.Column('subject', sa.Text(), nullable=True),
    sa.Column('subject_common_name', sa.String(length=255), nullable=True),
    sa.Column('issuer', sa.Text(), nullable=True),
    sa.Column('issuer_common_name', sa.String(length=255), nullable=True),
    sa.Column('serial_number', sa.String(length=80), nullable=True),
    sa.Column('sha256_fingerprint', sa.String(length=64), nullable=True),
    sa.Column('not_before', sa.DateTime(timezone=True), nullable=True),
    sa.Column('not_after', sa.DateTime(timezone=True), nullable=True),
    sa.Column('is_expired', sa.Boolean(), nullable=True),
    sa.Column('is_not_yet_valid', sa.Boolean(), nullable=True),
    sa.Column('days_until_expiry', sa.Integer(), nullable=True),
    sa.Column('validity_days', sa.Integer(), nullable=True),
    sa.Column('public_key_algorithm', sa.String(length=32), nullable=True),
    sa.Column('public_key_size', sa.Integer(), nullable=True),
    sa.Column('public_key_curve', sa.String(length=32), nullable=True),
    sa.Column('signature_algorithm', sa.String(length=64), nullable=True),
    sa.Column('signature_hash', sa.String(length=32), nullable=True),
    sa.Column('version', sa.String(length=16), nullable=True),
    sa.Column('san_dns', sa.JSON(), nullable=True),
    sa.Column('san_ip', sa.JSON(), nullable=True),
    sa.Column('basic_constraints_ca', sa.Boolean(), nullable=True),
    sa.Column('path_length', sa.Integer(), nullable=True),
    sa.Column('key_usage', sa.JSON(), nullable=True),
    sa.Column('extended_key_usage', sa.JSON(), nullable=True),
    sa.Column('self_signed', sa.Boolean(), nullable=True),
    sa.Column('chain_status', sa.String(length=32), nullable=False),
    sa.Column('chain_notes', sa.JSON(), nullable=True),
    sa.Column('hostname_match', sa.String(length=24), nullable=False),
    sa.Column('expected_hostname', sa.String(length=255), nullable=True),
    sa.Column('parse_status', sa.String(length=24), nullable=False),
    sa.Column('parse_error', sa.Text(), nullable=True),
    sa.ForeignKeyConstraint(['handshake_id'], ['tls_handshake.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('certificate', schema=None) as batch_op:
        batch_op.create_index('ix_certificate_fingerprint', ['sha256_fingerprint'], unique=False)
        batch_op.create_index('ix_certificate_handshake', ['handshake_id', 'chain_position'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('certificate', schema=None) as batch_op:
        batch_op.drop_index('ix_certificate_handshake')
        batch_op.drop_index('ix_certificate_fingerprint')

    op.drop_table('certificate')
    with op.batch_alter_table('tls_handshake', schema=None) as batch_op:
        batch_op.drop_index('ix_handshake_version')

    op.drop_table('tls_handshake')
    with op.batch_alter_table('finding', schema=None) as batch_op:
        batch_op.drop_index('ix_finding_rule')
        batch_op.drop_index('ix_finding_capture_severity')

    op.drop_table('finding')
    with op.batch_alter_table('analysis_feature', schema=None) as batch_op:
        batch_op.drop_index('ix_feature_capture')

    op.drop_table('analysis_feature')
    op.drop_table('report_artifact')
    with op.batch_alter_table('network_session', schema=None) as batch_op:
        batch_op.drop_index('ix_session_server')
        batch_op.drop_index('ix_session_protocol')
        batch_op.drop_index('ix_session_encryption')

    op.drop_table('network_session')
    with op.batch_alter_table('analysis_job', schema=None) as batch_op:
        batch_op.drop_index('ix_job_status')

    op.drop_table('analysis_job')
    with op.batch_alter_table('capture', schema=None) as batch_op:
        batch_op.drop_index('ix_capture_sha256')
        batch_op.drop_index('ix_capture_created_at')

    op.drop_table('capture')
    op.drop_table('rule_set_version')
