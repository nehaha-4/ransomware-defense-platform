import React from 'react'

export default function EmptyState({title, message}:{title:string, message:string}){
  return (
    <div className="bg-gray-800 p-6 rounded text-center">
      <div className="text-lg font-semibold">{title}</div>
      <div className="text-sm text-gray-400 mt-2">{message}</div>
    </div>
  )
}
