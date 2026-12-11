import React from 'react'
import type { Role } from './auth'

export const RoleContext = React.createContext<Role>('admin')
export const useRole = () => React.useContext(RoleContext)
