"""Add references column to mitre_techniques

Revision ID: d4e892b3c5f1
Revises: 37a16848993a
Create Date: 2026-12-27 15:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd4e892b3c5f1'
down_revision: Union[str, None] = '37a16848993a'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add references column to mitre_techniques table if it doesn't exist."""
    # Check if column already exists before attempting to add it
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    columns = [col['name'] for col in inspector.get_columns('mitre_techniques')]
    
    if 'references' not in columns:
        # SQLite doesn't support adding columns with constraints easily,
        # but we're only adding a nullable TEXT column which is safe
        op.add_column(
            'mitre_techniques',
            sa.Column('references', sa.Text(), nullable=True)
        )


def downgrade() -> None:
    """Remove references column from mitre_techniques table.
    
    Note: SQLite doesn't support dropping columns directly in older versions.
    This downgrade preserves data by renaming the table, recreating it without
    the column, copying data, and dropping the old table.
    
    WARNING: If you need to downgrade, ensure you have a backup of your database.
    """
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    columns = [col['name'] for col in inspector.get_columns('mitre_techniques')]
    
    if 'references' in columns:
        # For SQLite, we need to use the table recreation approach
        # This is data-safe as it preserves all other columns
        op.execute('''
            CREATE TABLE mitre_techniques_temp (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                technique_id TEXT NOT NULL,
                name TEXT NOT NULL,
                tactic TEXT NOT NULL,
                description TEXT,
                platform TEXT,
                detection TEXT,
                mitigation TEXT,
                sub_techniques TEXT,
                is_subtechnique BOOLEAN DEFAULT FALSE,
                parent_technique TEXT
            )
        ''')
        
        op.execute('''
            INSERT INTO mitre_techniques_temp (
                id, technique_id, name, tactic, description, platform,
                detection, mitigation, sub_techniques, is_subtechnique,
                parent_technique
            )
            SELECT 
                id, technique_id, name, tactic, description, platform,
                detection, mitigation, sub_techniques, is_subtechnique,
                parent_technique
            FROM mitre_techniques
        ''')
        
        op.execute('DROP TABLE mitre_techniques')
        op.execute('ALTER TABLE mitre_techniques_temp RENAME TO mitre_techniques')
        
        # Recreate indexes
        op.create_index(
            op.f('ix_mitre_techniques_tactic'),
            'mitre_techniques',
            ['tactic'],
            unique=False
        )
        op.create_index(
            op.f('ix_mitre_techniques_technique_id'),
            'mitre_techniques',
            ['technique_id'],
            unique=True
        )
