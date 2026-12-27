import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { Login } from '../pages/Login';
import { Signup } from '../pages/Signup';
import { ProtectedRoute } from '../App';
import { useAuth } from '../context/AuthContext';

vi.mock('../context/AuthContext', () => ({ useAuth: vi.fn() }));
const mockLogin = vi.fn();
const mockRegister = vi.fn();
const mockUseAuth = vi.mocked(useAuth);

function authState(overrides: Partial<ReturnType<typeof useAuth>> = {}) {
  return {
    user: null,
    isLoading: false,
    login: mockLogin,
    register: mockRegister,
    logout: vi.fn(),
    replaceUser: vi.fn(),
    isAuthenticated: false,
    ...overrides,
  };
}

describe('authentication UI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockUseAuth.mockReturnValue(authState());
  });
  afterEach(() => cleanup());

  it('submits the login form and shows API errors', async () => {
    const user = userEvent.setup();
    mockLogin.mockRejectedValueOnce({ response: { data: { detail: 'Incorrect credentials' } } });
    render(<MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}><Login /></MemoryRouter>);
    await user.type(screen.getByLabelText('Email or username'), 'analyst@example.com');
    await user.type(screen.getByLabelText('Password'), 'wrong-password');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Incorrect credentials');
    expect(mockLogin).toHaveBeenCalledWith('analyst@example.com', 'wrong-password');
  });

  it('authenticates through the backend and does not offer embedded demo credentials', async () => {
    const user = userEvent.setup();
    mockLogin.mockResolvedValueOnce(undefined);
    render(
      <MemoryRouter
        initialEntries={['/login']}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/" element={<p>Authenticated dashboard</p>} />
        </Routes>
      </MemoryRouter>,
    );

    await user.type(screen.getByLabelText('Email or username'), 'admin@example.test');
    await user.type(screen.getByLabelText('Password'), 'SyntheticValidPass123');
    expect(screen.queryByRole('button', { name: /demo sign in/i })).toBeNull();
    expect(document.body.textContent).not.toContain('honeytrap-admin');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByText('Authenticated dashboard')).toBeInTheDocument();
    expect(mockLogin).toHaveBeenCalledWith(
      'admin@example.test',
      'SyntheticValidPass123',
    );
  });

  it('validates confirmation and terms before registration', async () => {
    const user = userEvent.setup();
    render(<MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}><Signup /></MemoryRouter>);
    await user.type(screen.getByLabelText('Full name'), 'Synthetic User');
    await user.type(screen.getByLabelText('Email'), 'synthetic@example.com');
    await user.type(screen.getByLabelText('Password', { selector: '#password' }), 'SyntheticPass1234');
    await user.type(screen.getByLabelText('Confirm password'), 'DifferentPass1234');
    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Create account' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Passwords do not match');
    expect(mockRegister).not.toHaveBeenCalled();
  });

  it('shows registration success after valid signup', async () => {
    const user = userEvent.setup();
    mockRegister.mockResolvedValueOnce(undefined);
    render(<MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}><Signup /></MemoryRouter>);
    await user.type(screen.getByLabelText('Full name'), 'Synthetic User');
    await user.type(screen.getByLabelText('Email'), 'synthetic@example.com');
    await user.type(screen.getByLabelText('Password', { selector: '#password' }), 'SyntheticPass1234');
    await user.type(screen.getByLabelText('Confirm password'), 'SyntheticPass1234');
    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Create account' }));
    expect(await screen.findByRole('heading', { name: 'Account created' })).toBeInTheDocument();
    expect(mockRegister).toHaveBeenCalledWith('Synthetic User', 'synthetic@example.com', 'SyntheticPass1234', true);
  });

  it('redirects unauthenticated users to login and viewers away from admin routes', async () => {
    const renderProtected = (state: ReturnType<typeof useAuth>) => {
      mockUseAuth.mockReturnValue(state);
      return render(<MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }} initialEntries={['/users']}><Routes>
        <Route path="/users" element={<ProtectedRoute roles={['admin']}><p>Users administration</p></ProtectedRoute>} />
        <Route path="/login" element={<p>Login screen</p>} />
        <Route path="/" element={<p>Dashboard</p>} />
      </Routes></MemoryRouter>);
    };
    const unauthenticated = renderProtected(authState());
    expect(await screen.findByText('Login screen')).toBeInTheDocument();
    unauthenticated.unmount();
    renderProtected(authState({ isAuthenticated: true, user: { id: 3, username: 'viewer', full_name: 'Viewer', email: 'v@example.com', role: 'viewer', is_active: true, created_at: '' } }));
    expect(await screen.findByText('Dashboard')).toBeInTheDocument();
    expect(screen.queryByText('Users administration')).not.toBeInTheDocument();
  });
});
