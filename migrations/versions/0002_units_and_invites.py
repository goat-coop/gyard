# SPDX-License-Identifier: AGPL-3.0-or-later
"""GPrint units, memberships, and shareable invites.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-12
"""

from alembic import op
import sqlalchemy as sa

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'gprint_units',
        sa.Column('code', sa.String(length=16), nullable=False),
        sa.Column('secret_hash', sa.String(length=64), nullable=True),
        sa.Column('owner_id', sa.Uuid(), nullable=True),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('lan_ip', sa.String(length=64), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('claimed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['owner_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('code'),
    )
    op.create_index(op.f('ix_gprint_units_owner_id'), 'gprint_units', ['owner_id'], unique=False)

    op.create_table(
        'unit_members',
        sa.Column('unit_code', sa.String(length=16), nullable=False),
        sa.Column('user_id', sa.Uuid(), nullable=False),
        sa.Column('role', sa.String(length=16), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['unit_code'], ['gprint_units.code'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('unit_code', 'user_id'),
    )

    op.create_table(
        'unit_invites',
        sa.Column('code', sa.String(length=16), nullable=False),
        sa.Column('unit_code', sa.String(length=16), nullable=False),
        sa.Column('created_by', sa.Uuid(), nullable=False),
        sa.Column('label', sa.String(length=128), nullable=True),
        sa.Column('max_uses', sa.Integer(), nullable=True),
        sa.Column('uses', sa.Integer(), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['unit_code'], ['gprint_units.code'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('code'),
    )
    op.create_index(op.f('ix_unit_invites_unit_code'), 'unit_invites', ['unit_code'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_unit_invites_unit_code'), table_name='unit_invites')
    op.drop_table('unit_invites')
    op.drop_table('unit_members')
    op.drop_index(op.f('ix_gprint_units_owner_id'), table_name='gprint_units')
    op.drop_table('gprint_units')
