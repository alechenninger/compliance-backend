# frozen_string_literal: true

module V2
  # Policies for accessing Policies
  class PolicyPolicy < V2::ApplicationPolicy
    def index?
      true # FIXME: this is handled in scoping
    end

    # KESSEL: all of these would be replaced with check(default_workspace, permission, user)
    def show?
      match_account?
    end

    def update?
      match_account?
    end

    def destroy?
      match_account?
    end

    # Only show policies in our user account
    class Scope < V2::ApplicationPolicy::Scope
      def resolve
        # KESSEL: i think this stays the same, because you're not doing fine grained authorization
        # with kessel at a policy level.
        # In the future this would be joined with list_objects(Policy, view, user)
        # Or list_objects(Workspace, view_policies, user) 
        # (and then joined with the Policies workspaces, like inventory groups are used with hosts)
        return scope.none if user&.account_id.blank?

        scope.where(account_id: user.account_id)
      end
    end
  end
end
