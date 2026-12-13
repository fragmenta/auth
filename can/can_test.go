package can

import (
	"testing"
	"time"
)

// Some mock structs for use in testing

// user is a simplistic user with a role
type user struct {
	id   int64
	role int64
}

const (
	Reader     = 3
	Editor     = 10
	Admin      = 100
	SuperAdmin = 200
)

// Role returns the user role.
func (u *user) RoleID() int64 {
	return u.role
}

// UserID returns the user id for owned by check.
func (u *user) UserID() int64 {
	return u.id
}

const (
	PagesTable = "pages"
	PageOwner  = 999
)

type page struct {
	table string
	owner int64
}

// OwnedBy returns true if this user id owns this object.
func (p *page) OwnedBy(id int64) bool {
	return id == p.owner
}

// ResourceID returns a key unique to this model (we use table)
func (p *page) ResourceID() string {
	return p.table
}

// Test the can fuction operates as we expect for various permissions
func TestCanDo(t *testing.T) {
	var err error

	// Set up some users
	superadmin := &user{id: 10, role: SuperAdmin}
	admin := &user{id: 1, role: Admin}
	owner := &user{id: 2, role: Editor}
	reader := &user{id: 3, role: Reader}

	// Set up a resource owned by user 2
	p := &page{owner: 2, table: PagesTable}
	p2 := &page{owner: 1, table: PagesTable}

	// Set up some abilities to test against

	// Superadmins can do anything
	Authorise(SuperAdmin, ManageResource, Anything)

	// Admin can manage all pages
	Authorise(Admin, ManageResource, p.table)

	// Editor can manage their own pages and show others
	AuthoriseOwner(Editor, ManageResource, p.table)
	Authorise(Editor, ShowResource, p.table)

	// Reader can only show pages
	Authorise(Reader, ShowResource, p.table)

	// Superadmins can access all with just one rule
	err = Manage(p, superadmin)
	if err != nil {
		t.Fatalf("can: failed to manage page as superadmin %s", err)
	}
	err = Manage(p2, superadmin)
	if err != nil {
		t.Fatalf("can: failed to manage page as superadmin %s", err)
	}

	// Admins can access all
	err = Do(ManageResource, p, admin)
	if err != nil {
		t.Fatalf("can: failed to manage page as admin %s", err)
	}

	err = Do(CreateResource, p, admin)
	if err != nil {
		t.Fatalf("can: failed to create page as admin %s", err)
	}

	// Admins allowed all actions on all page resources
	err = Create(p, admin)
	if err != nil {
		t.Fatalf("can: failed to create page as admin %s", err)
	}

	err = Manage(p2, admin)
	if err != nil {
		t.Fatalf("can: failed to manage page2 as admin %s", err)
	}

	// Editor can access their own resource, but not another
	err = Do(ManageResource, p, owner)
	if err != nil {
		t.Fatalf("can: failed to manage page as editor %s", err)
	}

	// Editor can manage their resource
	err = Manage(p, owner)
	if err != nil {
		t.Fatalf("can: failed to manage page as editor %s", err)
	}

	// Editor can create pages as they have ManagesOwn
	err = Create(p, owner)
	if err != nil {
		t.Fatalf("can: failed to create page as editor %s", err)
	}

	// Editor cannot access admin's page so we should get error
	err = Do(ManageResource, p2, owner)
	if err == nil {
		t.Fatalf("can: failed to block manage page 2 as editor")
	}

	// Others can't access either page except on show so we should get error
	err = Manage(p, reader)
	if err == nil {
		t.Fatalf("can: failed to block page")
	}

	err = Destroy(p, reader)
	if err == nil {
		t.Fatalf("can: failed block destroy page")
	}

	err = Manage(p2, reader)
	if err == nil {
		t.Fatalf("can: failed block manage page")
	}

	err = Create(p2, reader)
	if err == nil {
		t.Fatalf("can: failed block create page")
	}

	err = Update(p2, reader)
	if err == nil {
		t.Fatalf("can: failed block update page")
	}

	err = List(p2, reader)
	if err == nil {
		t.Fatalf("can: failed block list page")
	}

	err = Destroy(p2, reader)
	if err == nil {
		t.Fatalf("can: failed block destroy page")
	}

	// Test list with nil param
	err = List(p, nil)
	if err == nil {
		t.Fatalf("can: failed to block page")
	}

	// Reader can show both pages but do nothing else
	err = Show(p, reader)
	if err != nil {
		t.Fatalf("can: failed block show page, %s", err)
	}

	err = Show(p2, reader)
	if err != nil {
		t.Fatalf("can: failed block show page, %s", err)
	}
}

// Test that a check which succeeds releases its lock, so abilities can still be added after it
func TestCanDoReleasesLock(t *testing.T) {
	admin := &user{id: 1, role: Admin}
	p := &page{owner: 2, table: PagesTable}

	done := make(chan error)
	go func() {
		Authorise(Admin, ManageResource, p.table)
		err := Manage(p, admin)
		Authorise(Reader, ShowResource, p.table)
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("can: failed to manage page as admin %s", err)
		}
	case <-time.After(time.Second):
		t.Fatalf("can: authorise blocked after a successful check")
	}
}

// Test that a nil resource is refused rather than causing a panic
func TestCanDoNilResource(t *testing.T) {
	admin := &user{id: 1, role: Admin}
	superadmin := &user{id: 10, role: SuperAdmin}
	Authorise(Admin, ShowResource, PagesTable)
	Authorise(SuperAdmin, ManageResource, Anything)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("can: panic on nil resource: %v", r)
		}
	}()

	if err := Show(nil, admin); err == nil {
		t.Errorf("can: show nil resource allowed for admin, want error")
	}
	if err := Manage(nil, superadmin); err == nil {
		t.Errorf("can: manage nil resource allowed for superadmin, want error")
	}
}

// Test that an owner-only ability on Anything still checks ownership
func TestCanDoOwnerAnything(t *testing.T) {
	const Contributor = 50
	contributor := &user{id: 7, role: Contributor}
	AuthoriseOwner(Contributor, UpdateResource, Anything)

	owned := &page{owner: 7, table: PagesTable}
	if err := Update(owned, contributor); err != nil {
		t.Errorf("can: update owned page refused: %s", err)
	}

	other := &page{owner: 8, table: PagesTable}
	if err := Update(other, contributor); err == nil {
		t.Errorf("can: update page owned by another user allowed, want error")
	}

	if err := Destroy(owned, contributor); err == nil {
		t.Errorf("can: destroy allowed by update ability, want error")
	}
}

// Test that an owner-only ManageResource ability deliberately checks ownership on create and list,
// so a user cannot create a record they do not own, and that Authorise grants create or list without ownership.
func TestCanDoOwnerManageCreateList(t *testing.T) {
	const Partner = 60
	const Agent = 61
	partner := &user{id: 7, role: Partner}
	agent := &user{id: 7, role: Agent}
	AuthoriseOwner(Partner, ManageResource, PagesTable)
	AuthoriseOwner(Agent, ManageResource, PagesTable)
	Authorise(Agent, CreateResource, PagesTable)
	Authorise(Agent, ListResource, PagesTable)

	owned := &page{owner: 7, table: PagesTable}
	other := &page{owner: 8, table: PagesTable}

	// Owner-only manage allows create and list only on records the user owns
	if err := Create(owned, partner); err != nil {
		t.Errorf("can: create owned page refused: %s", err)
	}
	if err := Create(other, partner); err == nil {
		t.Errorf("can: create page owned by another user allowed, want error")
	}
	if err := List(owned, partner); err != nil {
		t.Errorf("can: list owned page refused: %s", err)
	}
	if err := List(other, partner); err == nil {
		t.Errorf("can: list page owned by another user allowed, want error")
	}

	// Adding Authorise with CreateResource and ListResource grants them without ownership
	if err := Create(other, agent); err != nil {
		t.Errorf("can: create with Authorise refused: %s", err)
	}
	if err := List(other, agent); err != nil {
		t.Errorf("can: list with Authorise refused: %s", err)
	}

	// But other actions still require ownership
	if err := Update(other, agent); err == nil {
		t.Errorf("can: update page owned by another user allowed, want error")
	}
}
