# frozen_string_literal: true

module V2
  # Policies for accessing Systems
  class SystemPolicy < V2::ApplicationPolicy
    def index?
      # KESSEL: This stays; handled in scoping
      true # FIXME: this is handled in scoping
    end

    def show?
      # KESSEL: this should be replaced with check(system, view, user)
      match_account? && match_group?
    end

    def create?
      # KESSEL: I think this also stays; use SystemPolicy authorization logic
      true
    end

    def update?
      # KESSEL: this should be replaced with check(system, update, user)
      match_account? && match_group?
    end

    def destroy?
      # KESSEL: this should be replaced with check(system, destroy, user)
      match_account? && match_group?
    end

    def os_versions?
      true
    end

    private

    def match_account?
      # KESSEL: can probably be deleted
      record.org_id == user.org_id
    end

    def match_group?
      # KESSEL: can probably be deleted
      groups = user.inventory_groups
      # Global access || ungrouped host || group matching
      (groups == Rbac::ANY) || (record.groups.blank? && groups&.include?([])) || record.group_ids.intersect?(groups)
    end

    # Only show systems in our user account
    class Scope < V2::ApplicationPolicy::Scope
      def resolve
        user.cert_authenticated? ? resolve_cert_auth : resolve_regular
      end

      # In aggregations, we should not join with all systems, so scoping them `org_id`
      def aggregate
        base_scope
      end

      private

      def resolve_regular
        # KESSEL: do the same OR consider doing workspace (inventory group) lookup here
        # This is because we know the verb here, 
        # so we can do list_objects(workspace, view_systems, user)
        # I think you would still filter on org_id because this is effectively an implicit
        # query param, not an authorization function any more.
        # Cross org access will require making this "query param" explicit.
        # Cert auth path stays the same b/c we don't have cert auth identities (yet?)

        groups = user.inventory_groups

        # No access to systems if there is no org_id or any RBAC (group) rule available
        return scope.none if user.org_id.blank? || groups.blank?

        # Apply inventory group rules on the query if needed
        groups == Rbac::ANY ? base_scope : base_scope.with_groups(groups)
      end

      def resolve_cert_auth
        base_scope.where(V2::System::OWNER_ID.eq(user.system_owner_id))
      end

      def base_scope
        scope.where(org_id: user.org_id)
      end
    end
  end
end
